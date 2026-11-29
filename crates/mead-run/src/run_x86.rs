//! Linux PE32 execution with explicit Windows x86 ABI adapters.
mod atoms;
mod cabinet;
mod cryptoapi;
mod crt;
mod dll;
mod error_info;
mod threading_info;
mod site;
mod task_allocator;
mod gdiplus;
mod msi;
mod msxml;
mod lock_bytes;
mod shell_folder;
mod shell_data;
mod shell_item;
mod profile;
mod rtf;
mod safearray;
mod security;
mod shell_link;
use mead_host::linux::{
    x86::{Gates, Registers, TebSegment},
    ExecutableMapping,
};
use mead_loader::MappedImage;
use mead_pe::{Image, Symbol};
use mead_winapi::{kernel32 as k, storage as f};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::CStr,
    io, ptr,
    sync::{Arc, Condvar, Mutex},
};

#[derive(Clone)]
struct Import {
    dll: String,
    name: String,
}

const MODULES: &[&str] = &[
    "kernel32.dll",
    "advapi32.dll",
    "shell32.dll",
    "shfolder.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "user32.dll",
    "imm32.dll",
    "gdi32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "ntdll.dll",
    "powrprof.dll",
    "psapi.dll",
    "msi.dll",
    "crypt32.dll",
    "cabinet.dll",
    "rpcrt4.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "propsys.dll",
    "shlwapi.dll",
    "shcore.dll",
    "combase.dll",
    "pathcch.dll",
    "ext-ms-win-cmd-util-l1-1-0.dll",
    "cmdext.dll",
    "msxml3.dll",
    "msxml6.dll",
    "vcruntime140.dll",
];
const MODULE_TOKEN: u32 = 0x2000;
const DYNAMIC: &[(&str, &str)] = &[
    ("shell32.dll", "SHChangeNotify"),
    ("shell32.dll", "SHChangeNotifyRegister"),
    ("shell32.dll", "NTSHChangeNotifyRegister"),
    ("shell32.dll", "SHChangeNotifyDeregister"),
    ("shell32.dll", "SHChangeNotification_Lock"),
    ("shell32.dll", "SHChangeNotification_Unlock"),
    ("cmdext.dll", "DoSHChangeNotify"),
    ("ext-ms-win-cmd-util-l1-1-0.dll", "DoSHChangeNotify"),
    ("imm32.dll", "ImmCreateContext"),
    ("imm32.dll", "ImmDestroyContext"),
    ("imm32.dll", "ImmGetContext"),
    ("imm32.dll", "ImmReleaseContext"),
    ("imm32.dll", "ImmAssociateContext"),
    ("imm32.dll", "ImmAssociateContextEx"),
    ("imm32.dll", "ImmGetOpenStatus"),
    ("imm32.dll", "ImmSetOpenStatus"),
    ("imm32.dll", "ImmGetConversionStatus"),
    ("imm32.dll", "ImmSetConversionStatus"),
    ("imm32.dll", "ImmGetCompositionWindow"),
    ("imm32.dll", "ImmSetCompositionWindow"),
    ("imm32.dll", "ImmGetCandidateWindow"),
    ("imm32.dll", "ImmSetCandidateWindow"),
    ("imm32.dll", "ImmGetStatusWindowPos"),
    ("imm32.dll", "ImmSetStatusWindowPos"),
    ("imm32.dll", "ImmGetCompositionFontA"),
    ("imm32.dll", "ImmSetCompositionFontA"),
    ("imm32.dll", "ImmGetCompositionFontW"),
    ("imm32.dll", "ImmSetCompositionFontW"),
    ("imm32.dll", "ImmIsIME"),
    ("comdlg32.dll", "FindTextA"),
    ("comdlg32.dll", "FindTextW"),
    ("comdlg32.dll", "ReplaceTextA"),
    ("comdlg32.dll", "ReplaceTextW"),
    ("comdlg32.dll", "CommDlgExtendedError"),
    ("user32.dll", "GetDisplayConfigBufferSizes"),
    ("user32.dll", "QueryDisplayConfig"),
    ("user32.dll", "DisplayConfigGetDeviceInfo"),
    ("user32.dll", "SetWinEventHook"),
    ("user32.dll", "UnhookWinEvent"),
    ("user32.dll", "NotifyWinEvent"),
    ("ext-ms-win-cmd-util-l1-1-0.dll", "ShellExecuteWorker"),
    ("cmdext.dll", "ShellExecuteWorker"),
    ("gdi32.dll", "EnumFontsW"),
    ("gdi32.dll", "EnumFontFamiliesW"),
    ("gdi32.dll", "EnumFontFamiliesExW"),
    ("gdi32.dll", "GetObjectA"),
    ("gdi32.dll", "CreateDIBitmap"),
    ("gdi32.dll", "BitBlt"),
    ("gdi32.dll", "StretchBlt"),
    ("gdi32.dll", "StretchDIBits"),
    ("gdi32.dll", "SetDIBitsToDevice"),
    ("gdi32.dll", "SetDIBits"),
    ("gdi32.dll", "GetBitmapBits"),
    ("gdi32.dll", "SetBitmapBits"),
    ("gdi32.dll", "CreateCompatibleBitmap"),
    ("gdi32.dll", "CreateHalftonePalette"),
    ("gdi32.dll", "CreatePalette"),
    ("gdi32.dll", "SelectPalette"),
    ("gdi32.dll", "RealizePalette"),
    ("gdi32.dll", "GetPaletteEntries"),
    ("gdi32.dll", "ResizePalette"),
    ("gdi32.dll", "AnimatePalette"),
    ("gdi32.dll", "SetPaletteEntries"),
    ("gdi32.dll", "GetPixel"),
    ("gdi32.dll", "SetPixel"),
    ("gdi32.dll", "SetPixelV"),
    ("gdi32.dll", "GetNearestColor"),
    ("gdi32.dll", "GetNearestPaletteIndex"),
    ("gdi32.dll", "GetDIBColorTable"),
    ("gdi32.dll", "SetDIBColorTable"),
    ("gdi32.dll", "GetObjectType"),
    ("gdi32.dll", "GetCurrentObject"),
    ("gdi32.dll", "GetObjectW"),
    ("gdi32.dll", "CreateDCW"),
    ("oleaut32.dll", "VarI4FromCy"),
    ("oleaut32.dll", "VarR8FromCy"),
    ("oleaut32.dll", "VarI2FromCy"),
    ("oleaut32.dll", "VarR4FromCy"),
    ("oleaut32.dll", "VarCyFromI2"),
    ("oleaut32.dll", "VarCyFromR4"),
    ("oleaut32.dll", "VarCyFromUI1"),
    ("oleaut32.dll", "VarUI1FromCy"),
    ("oleaut32.dll", "VarCyFromI1"),
    ("oleaut32.dll", "VarI1FromCy"),
    ("oleaut32.dll", "VarCyFromUI2"),
    ("oleaut32.dll", "VarUI2FromCy"),
    ("oleaut32.dll", "VarCyFromUI4"),
    ("oleaut32.dll", "VarUI4FromCy"),
    ("oleaut32.dll", "VarCyFromI8"),
    ("oleaut32.dll", "VarI8FromCy"),
    ("oleaut32.dll", "VarCyFromUI8"),
    ("oleaut32.dll", "VarUI8FromCy"),
    ("oleaut32.dll", "VarR8FromDate"),
    ("oleaut32.dll", "VarDateFromR8"),
    ("oleaut32.dll", "VarDateFromCy"),
    ("oleaut32.dll", "VarCyFromDate"),
    ("oleaut32.dll", "VarCyFromI4"),
    ("oleaut32.dll", "VarCyFromR8"),
    ("oleaut32.dll", "VarCyFromBool"),
    ("oleaut32.dll", "VarBstrFromCy"),
    ("oleaut32.dll", "VarBoolFromCy"),
    ("oleaut32.dll", "VarCyAdd"),
    ("oleaut32.dll", "VarCyMul"),
    ("oleaut32.dll", "VarCySub"),
    ("oleaut32.dll", "VarCyAbs"),
    ("oleaut32.dll", "VarCyNeg"),
    ("oleaut32.dll", "VarCyMulI4"),
    ("oleaut32.dll", "VarCyMulI8"),
    ("oleaut32.dll", "VarCyFix"),
    ("oleaut32.dll", "VarCyInt"),
    ("oleaut32.dll", "VarCyRound"),
    ("oleaut32.dll", "VarCyCmp"),
    ("oleaut32.dll", "VarCyCmpR8"),
    ("oleaut32.dll", "VarCyFromStr"),
    ("oleaut32.dll", "VarI4FromR8"),
    ("oleaut32.dll", "VarI4FromBool"),
    ("oleaut32.dll", "VarR8FromI4"),
    ("oleaut32.dll", "VarR8FromBool"),
    ("oleaut32.dll", "VarBoolFromI4"),
    ("oleaut32.dll", "VarBoolFromDate"),
    ("oleaut32.dll", "VarDateFromUI1"),
    ("oleaut32.dll", "VarDateFromI2"),
    ("oleaut32.dll", "VarDateFromI4"),
    ("oleaut32.dll", "VarDateFromR4"),
    ("oleaut32.dll", "VarDateFromI1"),
    ("oleaut32.dll", "VarDateFromUI2"),
    ("oleaut32.dll", "VarDateFromUI4"),
    ("oleaut32.dll", "VarDateFromI8"),
    ("oleaut32.dll", "VarDateFromUI8"),
    ("oleaut32.dll", "VarI2FromDate"),
    ("oleaut32.dll", "VarI4FromDate"),
    ("oleaut32.dll", "VarR4FromDate"),
    ("oleaut32.dll", "VarUI1FromDate"),
    ("oleaut32.dll", "VarI1FromDate"),
    ("oleaut32.dll", "VarUI2FromDate"),
    ("oleaut32.dll", "VarUI4FromDate"),
    ("oleaut32.dll", "VarI8FromDate"),
    ("oleaut32.dll", "VarUI8FromDate"),
    ("oleaut32.dll", "VarDateFromBool"),
    ("oleaut32.dll", "VarBoolFromR8"),
    ("oleaut32.dll", "DispGetParam"),
    ("oleaut32.dll", "DispGetIDsOfNames"),
    ("oleaut32.dll", "DispInvoke"),
    ("oleaut32.dll", "SetErrorInfo"),
    ("oleaut32.dll", "GetErrorInfo"),
    ("combase.dll", "SetErrorInfo"),
    ("combase.dll", "GetErrorInfo"),
    ("combase.dll", "SetRestrictedErrorInfo"),
    ("combase.dll", "GetRestrictedErrorInfo"),
    ("combase.dll", "RoGetMatchingRestrictedErrorInfo"),
    ("combase.dll", "RoInitialize"),
    ("combase.dll", "RoGetApartmentIdentifier"),
    ("combase.dll", "RoUninitialize"),
    ("combase.dll", "RoOriginateError"),
    ("combase.dll", "RoOriginateErrorW"),
    ("combase.dll", "RoTransformError"),
    ("combase.dll", "RoTransformErrorW"),
    ("combase.dll", "WindowsCreateString"),
    ("combase.dll", "WindowsCreateStringReference"),
    ("combase.dll", "WindowsDeleteString"),
    ("combase.dll", "WindowsCompareStringOrdinal"),
    ("combase.dll", "WindowsConcatString"),
    ("combase.dll", "WindowsInspectString"),
    ("combase.dll", "WindowsInspectString2"),
    ("combase.dll", "WindowsReplaceString"),
    ("combase.dll", "WindowsTrimStringStart"),
    ("combase.dll", "WindowsTrimStringEnd"),
    ("combase.dll", "WindowsSubstring"),
    ("combase.dll", "WindowsSubstringWithSpecifiedLength"),
    ("combase.dll", "WindowsPreallocateStringBuffer"),
    ("combase.dll", "WindowsPromoteStringBuffer"),
    ("combase.dll", "WindowsDeleteStringBuffer"),
    ("combase.dll", "WindowsDuplicateString"),
    ("combase.dll", "WindowsIsStringEmpty"),
    ("combase.dll", "WindowsGetStringLen"),
    ("combase.dll", "WindowsGetStringRawBuffer"),
    ("combase.dll", "WindowsStringHasEmbeddedNull"),
    ("combase.dll", "RoClearError"),
    ("combase.dll", "RoReportUnhandledError"),
    ("combase.dll", "RoCaptureErrorContext"),
    ("combase.dll", "RoFailFastWithErrorContext"),
    ("combase.dll", "RoGetErrorReportingFlags"),
    ("combase.dll", "RoSetErrorReportingFlags"),
    ("advapi32.dll", "EncryptFileW"),
    ("advapi32.dll", "EncryptFileA"),
    ("advapi32.dll", "DecryptFileA"),
    ("advapi32.dll", "FileEncryptionStatusA"),
    ("advapi32.dll", "DecryptFileW"),
    ("advapi32.dll", "FileEncryptionStatusW"),
    ("advapi32.dll", "DuplicateEncryptionInfoFile"),
    ("user32.dll", "IsIconic"),
    ("user32.dll", "IsZoomed"),
    ("user32.dll", "GetGUIThreadInfo"),
    ("user32.dll", "GetDoubleClickTime"),
    ("user32.dll", "SetDoubleClickTime"),
    ("user32.dll", "CreateCaret"),
    ("user32.dll", "DestroyCaret"),
    ("user32.dll", "GetCaretPos"),
    ("user32.dll", "SetCaretPos"),
    ("user32.dll", "HideCaret"),
    ("user32.dll", "ShowCaret"),
    ("user32.dll", "GetCaretBlinkTime"),
    ("user32.dll", "SetCaretBlinkTime"),
    ("kernel32.dll", "SetThreadStackGuarantee"),
    ("kernel32.dll", "RegisterApplicationRestart"),
    ("kernel32.dll", "UnregisterApplicationRestart"),
    ("kernel32.dll", "GetApplicationRestartSettings"),
    ("kernel32.dll", "DisableThreadLibraryCalls"),
    ("shell32.dll", "QueryFullProcessImageNameWStub"),
    ("shell32.dll", "ShellAboutW"),
    ("kernel32.dll", "GetEnvironmentStrings"),
    ("kernel32.dll", "Process32NextW"),
    ("kernel32.dll", "Process32FirstW"),
    ("kernel32.dll", "Process32Next"),
    ("kernel32.dll", "Process32First"),
    ("kernel32.dll", "CreateToolhelp32Snapshot"),
    ("kernel32.dll", "GetEnvironmentStringsA"),
    ("kernel32.dll", "FreeEnvironmentStringsA"),
    ("kernel32.dll", "GetEnvironmentStringsW"),
    ("kernel32.dll", "FreeEnvironmentStringsW"),
    ("kernel32.dll", "NeedCurrentDirectoryForExePathW"),
    ("kernel32.dll", "SetEnvironmentStringsW"),
    ("kernel32.dll", "FlushConsoleInputBuffer"),
    ("kernel32.dll", "SetConsoleTextAttribute"),
    ("kernel32.dll", "GetConsoleScreenBufferInfo"),
    ("kernel32.dll", "ScrollConsoleScreenBufferW"),
    ("kernel32.dll", "SetStdHandle"),
    ("kernel32.dll", "GetStdHandle"),
    ("kernel32.dll", "SetConsoleTitleW"),
    ("kernel32.dll", "GetConsoleTitleW"),
    ("kernel32.dll", "CaptureStackBackTrace"),
    ("kernel32.dll", "RtlCaptureStackBackTrace"),
    ("ntdll.dll", "RtlCaptureStackBackTrace"),
    ("ntdll.dll", "RtlWalkFrameChain"),
    ("kernel32.dll", "SetUnhandledExceptionFilter"),
    ("kernel32.dll", "AddVectoredContinueHandler"),
    ("kernel32.dll", "RemoveVectoredContinueHandler"),
    ("kernel32.dll", "PeekConsoleInputA"),
    ("kernel32.dll", "PeekConsoleInputW"),
    ("kernel32.dll", "GetNumberOfConsoleInputEvents"),
    ("kernel32.dll", "WriteConsoleInputA"),
    ("kernel32.dll", "WriteConsoleInputW"),
    ("kernel32.dll", "GetConsoleCP"),
    ("kernel32.dll", "SetConsoleCP"),
    ("kernel32.dll", "SetConsoleOutputCP"),
    ("kernel32.dll", "GetConsoleOutputCP"),
    ("kernel32.dll", "ReadConsoleA"),
    ("kernel32.dll", "WriteConsoleA"),
    ("kernel32.dll", "ReadConsoleInputA"),
    ("kernel32.dll", "ReadConsoleInputW"),
    ("kernel32.dll", "SetConsoleCtrlHandler"),
    ("kernel32.dll", "GenerateConsoleCtrlEvent"),
    ("kernel32.dll", "QueueUserAPC"),
    ("kernel32.dll", "SleepEx"),
    ("kernel32.dll", "CreateSemaphoreA"),
    ("kernel32.dll", "CreateSemaphoreW"),
    ("kernel32.dll", "CreateSemaphoreExA"),
    ("kernel32.dll", "CreateSemaphoreExW"),
    ("kernel32.dll", "OpenSemaphoreA"),
    ("kernel32.dll", "OpenSemaphoreW"),
    ("kernel32.dll", "ReleaseSemaphore"),
    ("kernel32.dll", "CreateEventA"),
    ("kernel32.dll", "CreateEventExA"),
    ("kernel32.dll", "CreateEventExW"),
    ("kernel32.dll", "OpenEventA"),
    ("kernel32.dll", "OpenEventW"),
    ("kernel32.dll", "CreateMutexA"),
    ("kernel32.dll", "CreateMutexW"),
    ("kernel32.dll", "CreateMutexExA"),
    ("kernel32.dll", "CreateMutexExW"),
    ("kernel32.dll", "OpenMutexA"),
    ("kernel32.dll", "OpenMutexW"),
    ("kernel32.dll", "ReleaseMutex"),
    ("kernel32.dll", "SignalObjectAndWait"),
    ("kernel32.dll", "WaitForSingleObjectEx"),
    ("kernel32.dll", "WaitForMultipleObjectsEx"),
    ("ntdll.dll", "NtTestAlert"),
    ("ntdll.dll", "ZwTestAlert"),
    ("ntdll.dll", "RtlPcToFileHeader"),
    ("kernel32.dll", "RtlPcToFileHeader"),
    ("ntdll.dll", "NtContinue"),
    ("ntdll.dll", "ZwContinue"),
    ("ntdll.dll", "RtlAddVectoredExceptionHandler"),
    ("ntdll.dll", "RtlRemoveVectoredExceptionHandler"),
    ("ntdll.dll", "RtlAddVectoredContinueHandler"),
    ("ntdll.dll", "RtlRemoveVectoredContinueHandler"),
    ("kernel32.dll", "AddVectoredExceptionHandler"),
    ("kernel32.dll", "RemoveVectoredExceptionHandler"),
    ("kernel32.dll", "RaiseException"),
    ("kernel32.dll", "RaiseFailFastException"),
    ("kernel32.dll", "UnhandledExceptionFilter"),
    ("kernel32.dll", "SetFileApisToANSI"),
    ("kernel32.dll", "SetFileApisToOEM"),
    ("kernel32.dll", "AreFileApisANSI"),
    ("kernel32.dll", "InitializeConditionVariable"),
    ("kernel32.dll", "WakeConditionVariable"),
    ("kernel32.dll", "WakeAllConditionVariable"),
    ("kernel32.dll", "SleepConditionVariableCS"),
    ("kernel32.dll", "RtlUnwind"),
    ("ntdll.dll", "RtlUnwind"),
    ("kernel32.dll", "SetThreadDescription"),
    ("kernel32.dll", "GetTempPath2W"),
    ("kernel32.dll", "WaitOnAddress"),
    ("ntdll.dll", "RtlRunOnceInitialize"),
    ("ntdll.dll", "RtlRunOnceBeginInitialize"),
    ("ntdll.dll", "RtlRunOnceComplete"),
    ("ntdll.dll", "RtlRunOnceExecuteOnce"),
    ("kernel32.dll", "InitOnceInitialize"),
    ("kernel32.dll", "InitOnceBeginInitialize"),
    ("kernel32.dll", "InitOnceComplete"),
    ("kernel32.dll", "InitOnceExecuteOnce"),
    ("kernel32.dll", "WakeByAddressSingle"),
    ("kernel32.dll", "WakeByAddressAll"),
    ("kernel32.dll", "InitializeSRWLock"),
    ("kernel32.dll", "AcquireSRWLockExclusive"),
    ("kernel32.dll", "AcquireSRWLockShared"),
    ("kernel32.dll", "ReleaseSRWLockExclusive"),
    ("kernel32.dll", "ReleaseSRWLockShared"),
    ("kernel32.dll", "TryAcquireSRWLockExclusive"),
    ("kernel32.dll", "TryAcquireSRWLockShared"),
    ("kernel32.dll", "SleepConditionVariableSRW"),
    ("kernel32.dll", "InitializeCriticalSection"),
    ("kernel32.dll", "InitializeCriticalSectionAndSpinCount"),
    ("kernel32.dll", "EnterCriticalSection"),
    ("kernel32.dll", "LeaveCriticalSection"),
    ("kernel32.dll", "TryEnterCriticalSection"),
    ("kernel32.dll", "SetCriticalSectionSpinCount"),
    ("kernel32.dll", "InitializeCriticalSectionEx"),
    ("kernel32.dll", "DeleteCriticalSection"),
    ("kernel32.dll", "CreateThreadpoolTimer"),
    ("kernel32.dll", "SetThreadpoolTimer"),
    ("kernel32.dll", "SetThreadpoolTimerEx"),
    ("kernel32.dll", "IsThreadpoolTimerSet"),
    ("kernel32.dll", "WaitForThreadpoolTimerCallbacks"),
    ("kernel32.dll", "CloseThreadpoolTimer"),
    ("uxtheme.dll", "GetBufferedPaintBits"),
    ("uxtheme.dll", "BufferedPaintClear"),
    ("uxtheme.dll", "BufferedPaintSetAlpha"),
    ("uxtheme.dll", "BeginBufferedAnimation"),
    ("uxtheme.dll", "EndBufferedAnimation"),
    ("uxtheme.dll", "BufferedPaintRenderAnimation"),
    ("uxtheme.dll", "BufferedPaintStopAllAnimations"),
    ("uxtheme.dll", "BufferedPaintInit"),
    ("uxtheme.dll", "BufferedPaintUnInit"),
    ("uxtheme.dll", "BeginBufferedPaint"),
    ("uxtheme.dll", "EndBufferedPaint"),
    ("uxtheme.dll", "GetBufferedPaintDC"),
    ("uxtheme.dll", "GetBufferedPaintTargetDC"),
    ("uxtheme.dll", "GetBufferedPaintTargetRect"),
    ("comctl32.dll", "FlatSB_GetScrollRange"),
    ("comctl32.dll", "FlatSB_SetScrollRange"),
    ("user32.dll", "GetScrollPos"),
    ("user32.dll", "GetScrollRange"),
    ("user32.dll", "SetScrollRange"),
    ("comctl32.dll", "InitCommonControls"),
    ("comctl32.dll", "InitCommonControlsEx"),
    ("comctl32.dll", "_TrackMouseEvent"),
    ("comctl32.dll", "ImageList_Duplicate"),
    ("comctl32.dll", "ImageList_GetIcon"),
    ("comctl32.dll", "ImageList_GetBkColor"),
    ("comctl32.dll", "ImageList_Merge"),
    ("comctl32.dll", "ImageList_Copy"),
    ("comctl32.dll", "ImageList_SetImageCount"),
    ("comctl32.dll", "ImageList_GetImageCount"),
    ("comctl32.dll", "ImageList_ReplaceIcon"),
    ("comctl32.dll", "ImageList_SetBkColor"),
    ("comctl32.dll", "ImageList_Create"),
    ("comctl32.dll", "ImageList_Add"),
    ("comctl32.dll", "ImageList_Replace"),
    ("comctl32.dll", "ImageList_AddMasked"),
    ("comctl32.dll", "ImageList_Destroy"),
    ("comctl32.dll", "ImageList_GetImageInfo"),
    ("comctl32.dll", "ImageList_GetImageRect"),
    ("comctl32.dll", "ImageList_GetIconSize"),
    ("comctl32.dll", "ImageList_SetIconSize"),
    ("comctl32.dll", "ImageList_SetOverlayImage"),
    ("comctl32.dll", "ImageList_DrawIndirect"),
    ("comctl32.dll", "ImageList_DrawEx"),
    ("comctl32.dll", "ImageList_Draw"),
    ("comctl32.dll", "ImageList_Remove"),
    ("comctl32.dll", "InitializeFlatSB"),
    ("comctl32.dll", "UninitializeFlatSB"),
    ("comctl32.dll", "FlatSB_SetScrollInfo"),
    ("comctl32.dll", "FlatSB_GetScrollInfo"),
    ("comctl32.dll", "FlatSB_SetScrollPos"),
    ("comctl32.dll", "FlatSB_GetScrollPos"),
    ("comctl32.dll", "FlatSB_SetScrollProp"),
    ("comctl32.dll", "FlatSB_GetScrollProp"),
    ("kernel32.dll", "GetErrorMode"),
    ("kernel32.dll", "GetThreadErrorMode"),
    ("kernel32.dll", "SetThreadErrorMode"),
    ("ntdll.dll", "RtlGetThreadErrorMode"),
    ("ntdll.dll", "RtlSetThreadErrorMode"),
    ("kernel32.dll", "SetErrorMode"),
    ("kernel32.dll", "GetDriveTypeA"),
    ("kernel32.dll", "GetLogicalDrives"),
    ("kernel32.dll", "GetLogicalDriveStringsA"),
    ("kernel32.dll", "GetLogicalDriveStringsW"),
    ("kernel32.dll", "GetVolumePathNameA"),
    ("kernel32.dll", "GetVolumeInformationByHandleW"),
    ("kernel32.dll", "GetVolumeInformationA"),
    ("kernel32.dll", "GetDiskFreeSpaceA"),
    ("kernel32.dll", "GetDiskFreeSpaceExA"),
    ("kernel32.dll", "GetDiskFreeSpaceExW"),
    ("kernel32.dll", "CopyFileA"),
    ("kernel32.dll", "MoveFileA"),
    ("kernel32.dll", "SetFileAttributesA"),
    ("kernel32.dll", "ExpandEnvironmentStringsA"),
    ("kernel32.dll", "GetComputerNameA"),
    ("kernel32.dll", "SetDllDirectoryA"),
    ("kernel32.dll", "ExpandEnvironmentStringsW"),
    ("kernel32.dll", "SystemTimeToTzSpecificLocalTimeEx"),
    ("kernel32.dll", "TzSpecificLocalTimeToSystemTimeEx"),
    ("kernel32.dll", "EnumDynamicTimeZoneInformation"),
    ("kernel32.dll", "GetDynamicTimeZoneInformation"),
    ("kernel32.dll", "GetDynamicTimeZoneInformationEffectiveYears"),
    ("kernel32.dll", "GetTimeZoneInformationForYear"),
    ("kernel32.dll", "GetTimeZoneInformation"),
    ("kernel32.dll", "SystemTimeToTzSpecificLocalTime"),
    ("kernel32.dll", "TzSpecificLocalTimeToSystemTime"),
    ("kernel32.dll", "GetTickCount"),
    ("kernel32.dll", "QueryInterruptTime"),
    ("kernel32.dll", "QueryInterruptTimePrecise"),
    ("kernel32.dll", "QueryUnbiasedInterruptTime"),
    ("kernel32.dll", "QueryUnbiasedInterruptTimePrecise"),
    ("kernel32.dll", "GetTickCount64"),
    ("kernel32.dll", "GetCPInfoExA"),
    ("kernel32.dll", "IsDBCSLeadByte"),
    ("kernel32.dll", "IsDBCSLeadByteEx"),
    ("kernel32.dll", "EnumSystemCodePagesA"),
    ("kernel32.dll", "EnumSystemCodePagesW"),
    ("user32.dll", "CharToOemA"),
    ("user32.dll", "CharToOemW"),
    ("user32.dll", "OemToCharA"),
    ("user32.dll", "OemToCharW"),
    ("user32.dll", "CharToOemBuffA"),
    ("user32.dll", "CharToOemBuffW"),
    ("user32.dll", "OemToCharBuffA"),
    ("user32.dll", "OemToCharBuffW"),
    ("normaliz.dll", "IdnToNameprepUnicode"),
    ("kernel32.dll", "IdnToNameprepUnicode"),
    ("normaliz.dll", "IdnToAscii"),
    ("normaliz.dll", "IdnToUnicode"),
    ("kernel32.dll", "IdnToAscii"),
    ("kernel32.dll", "IdnToUnicode"),
    ("normaliz.dll", "NormalizeString"),
    ("normaliz.dll", "IsNormalizedString"),
    ("kernel32.dll", "NormalizeString"),
    ("kernel32.dll", "IsNormalizedString"),
    ("kernel32.dll", "FoldStringA"),
    ("kernel32.dll", "FoldStringW"),
    ("kernel32.dll", "EnumSystemGeoID"),
    ("kernel32.dll", "EnumSystemGeoNames"),
    ("kernel32.dll", "GetUserGeoID"),
    ("kernel32.dll", "GetUserDefaultGeoName"),
    ("kernel32.dll", "GetGeoInfoA"),
    ("kernel32.dll", "GetGeoInfoW"),
    ("kernel32.dll", "GetGeoInfoEx"),
    ("kernel32.dll", "GetCurrencyFormatA"),
    ("kernel32.dll", "GetCurrencyFormatW"),
    ("kernel32.dll", "GetCurrencyFormatEx"),
    ("kernel32.dll", "GetNumberFormatA"),
    ("kernel32.dll", "GetNumberFormatW"),
    ("kernel32.dll", "GetNumberFormatEx"),
    ("kernel32.dll", "GetCalendarInfoA"),
    ("kernel32.dll", "GetCalendarInfoW"),
    ("kernel32.dll", "GetCalendarInfoEx"),
    ("kernel32.dll", "EnumCalendarInfoExA"),
    ("kernel32.dll", "EnumCalendarInfoExW"),
    ("kernel32.dll", "EnumCalendarInfoExEx"),
    ("kernel32.dll", "GetDateFormatA"),
    ("kernel32.dll", "GetDateFormatW"),
    ("kernel32.dll", "GetDateFormatEx"),
    ("kernel32.dll", "GetTimeFormatA"),
    ("kernel32.dll", "GetTimeFormatW"),
    ("kernel32.dll", "GetTimeFormatEx"),
    ("kernel32.dll", "EnumDateFormatsA"),
    ("kernel32.dll", "EnumDateFormatsW"),
    ("kernel32.dll", "EnumDateFormatsExA"),
    ("kernel32.dll", "EnumDateFormatsExW"),
    ("kernel32.dll", "EnumDateFormatsExEx"),
    ("kernel32.dll", "EnumTimeFormatsA"),
    ("kernel32.dll", "EnumTimeFormatsW"),
    ("kernel32.dll", "EnumTimeFormatsEx"),
    ("kernel32.dll", "EnumCalendarInfoA"),
    ("kernel32.dll", "EnumCalendarInfoW"),
    ("kernel32.dll", "GetSystemDefaultLocaleName"),
    ("kernel32.dll", "EnumUILanguagesA"),
    ("kernel32.dll", "EnumUILanguagesW"),
    ("kernel32.dll", "EnumSystemLocalesA"),
    ("kernel32.dll", "EnumSystemLocalesW"),
    ("kernel32.dll", "EnumSystemLocalesEx"),
    ("kernel32.dll", "ResolveLocaleName"),
    ("kernel32.dll", "GetUserDefaultLocaleName"),
    ("kernel32.dll", "IsValidLocaleName"),
    ("kernel32.dll", "LCIDToLocaleName"),
    ("kernel32.dll", "LocaleNameToLCID"),
    ("kernel32.dll", "GetLocaleInfoEx"),
    ("kernel32.dll", "GetStringTypeA"),
    ("kernel32.dll", "GetStringTypeExW"),
    ("kernel32.dll", "MultiByteToWideChar"),
    ("kernel32.dll", "WideCharToMultiByte"),
    ("advapi32.dll", "EventActivityIdControl"),
    ("advapi32.dll", "EventWriteEx"),
    ("advapi32.dll", "EventWriteString"),
    ("advapi32.dll", "EventRegister"),
    ("advapi32.dll", "EventUnregister"),
    ("advapi32.dll", "EventSetInformation"),
    ("advapi32.dll", "EventWrite"),
    ("advapi32.dll", "EventWriteTransfer"),
    ("advapi32.dll", "EventEnabled"),
    ("advapi32.dll", "EventProviderEnabled"),
    ("ntdll.dll", "EtwEventActivityIdControl"),
    ("ntdll.dll", "EtwEventWriteEx"),
    ("ntdll.dll", "EtwEventWriteString"),
    ("ntdll.dll", "EtwEventRegister"),
    ("ntdll.dll", "EtwEventUnregister"),
    ("ntdll.dll", "EtwEventSetInformation"),
    ("ntdll.dll", "EtwEventWrite"),
    ("ntdll.dll", "EtwEventWriteTransfer"),
    ("ntdll.dll", "EtwEventEnabled"),
    ("ntdll.dll", "EtwEventProviderEnabled"),
    ("sechost.dll", "EventActivityIdControl"),
    ("sechost.dll", "EventWriteEx"),
    ("sechost.dll", "EventWriteString"),
    ("sechost.dll", "EventRegister"),
    ("sechost.dll", "EventUnregister"),
    ("sechost.dll", "EventSetInformation"),
    ("sechost.dll", "EventWrite"),
    ("sechost.dll", "EventWriteTransfer"),
    ("sechost.dll", "EventEnabled"),
    ("sechost.dll", "EventProviderEnabled"),
    ("propsys.dll", "PSFormatForDisplay"),
    ("propsys.dll", "PSFormatForDisplayAlloc"),
    ("propsys.dll", "PSPropertyKeyFromString"),
    ("propsys.dll", "PSStringFromPropertyKey"),
    ("propsys.dll", "InitPropVariantFromStringVector"),
    ("oleaut32.dll", "SafeArrayCreate"),
    ("oleaut32.dll", "SafeArrayDestroy"),
    ("oleaut32.dll", "SafeArrayGetDim"),
    ("oleaut32.dll", "SafeArrayGetElemsize"),
    ("oleaut32.dll", "SafeArrayGetUBound"),
    ("oleaut32.dll", "SafeArrayGetLBound"),
    ("oleaut32.dll", "SafeArrayLock"),
    ("oleaut32.dll", "SafeArrayUnlock"),
    ("oleaut32.dll", "SafeArrayAccessData"),
    ("oleaut32.dll", "SafeArrayUnaccessData"),
    ("oleaut32.dll", "SafeArrayGetElement"),
    ("oleaut32.dll", "SafeArrayPtrOfIndex"),
    ("oleaut32.dll", "SafeArrayPutElement"),
    ("oleaut32.dll", "SafeArrayCopy"),
    ("oleaut32.dll", "SafeArrayGetVartype"),
    ("oleaut32.dll", "SafeArrayCreateVector"),
    ("oleaut32.dll", "SafeArrayAllocDescriptor"),
    ("oleaut32.dll", "SafeArrayAllocData"),
    ("oleaut32.dll", "SafeArrayDestroyDescriptor"),
    ("oleaut32.dll", "SafeArrayDestroyData"),
    ("oleaut32.dll", "SafeArrayAllocDescriptorEx"),
    ("oleaut32.dll", "SafeArrayCreateEx"),
    ("oleaut32.dll", "SafeArrayCreateVectorEx"),
    ("oleaut32.dll", "VariantInit"),
    ("oleaut32.dll", "VariantChangeType"),
    ("oleaut32.dll", "VariantChangeTypeEx"),
    ("oleaut32.dll", "VariantClear"),
    ("oleaut32.dll", "VariantCopy"),
    ("ole32.dll", "PropVariantClear"),
    ("ole32.dll", "FreePropVariantArray"),
    ("combase.dll", "FreePropVariantArray"),
    ("combase.dll", "PropVariantClear"),
    ("combase.dll", "PropVariantCopy"),
    ("ole32.dll", "ReleaseStgMedium"),
    ("ole32.dll", "PropVariantCopy"),
    ("propsys.dll", "PropVariantToBoolean"),
    ("propsys.dll", "PropVariantToDouble"),
    ("propsys.dll", "PropVariantToDoubleWithDefault"),
    ("propsys.dll", "PropVariantToBooleanWithDefault"),
    ("propsys.dll", "PropVariantToInt16"),
    ("propsys.dll", "PropVariantToInt32"),
    ("propsys.dll", "PropVariantToInt64"),
    ("propsys.dll", "PropVariantToUInt16"),
    ("propsys.dll", "PropVariantToUInt32"),
    ("propsys.dll", "PropVariantToUInt64"),
    ("propsys.dll", "PropVariantToInt16WithDefault"),
    ("propsys.dll", "PropVariantToInt32WithDefault"),
    ("propsys.dll", "PropVariantToInt64WithDefault"),
    ("propsys.dll", "PropVariantToUInt16WithDefault"),
    ("propsys.dll", "PropVariantToUInt32WithDefault"),
    ("propsys.dll", "PropVariantToUInt64WithDefault"),
    ("propsys.dll", "PropVariantToString"),
    ("propsys.dll", "PropVariantToStringWithDefault"),
    ("propsys.dll", "VariantToStringWithDefault"),
    ("propsys.dll", "PropVariantToGUID"),
    ("propsys.dll", "InitPropVariantFromCLSID"),
    ("propsys.dll", "InitPropVariantFromGUIDAsString"),
    ("propsys.dll", "InitPropVariantFromGUIDAsBuffer"),
    ("propsys.dll", "InitPropVariantFromBuffer"),
    ("propsys.dll", "InitVariantFromBuffer"),
    ("propsys.dll", "PropVariantToBuffer"),
    ("propsys.dll", "VariantToBuffer"),
    ("propsys.dll", "InitVariantFromGUIDAsString"),
    ("propsys.dll", "VariantToGUID"),
    ("propsys.dll", "PropVariantToFileTime"),
    ("propsys.dll", "InitPropVariantFromFileTime"),
    ("propsys.dll", "InitPropVariantFromFileTimeVector"),
    ("propsys.dll", "PropVariantGetFileTimeElem"),
    ("propsys.dll", "PropVariantToFileTimeVector"),
    ("propsys.dll", "PropVariantToFileTimeVectorAlloc"),
    ("propsys.dll", "PropVariantGetElementCount"),
    ("propsys.dll", "VariantGetElementCount"),
    ("propsys.dll", "InitVariantFromFileTime"),
    ("propsys.dll", "PropVariantToStringAlloc"),
    ("propsys.dll", "PropVariantToStringVectorAlloc"),
    ("propsys.dll", "PSGetNameFromPropertyKey"),
    ("wtsapi32.dll", "WTSRegisterSessionNotification"),
    ("wtsapi32.dll", "WTSUnRegisterSessionNotification"),
    ("oleaut32.dll", "SysAllocString"),
    ("oleaut32.dll", "SysReAllocString"),
    ("oleaut32.dll", "SysAllocStringLen"),
    ("oleaut32.dll", "SysReAllocStringLen"),
    ("oleaut32.dll", "SysStringLen"),
    ("oleaut32.dll", "VariantCopyInd"),
    ("oleaut32.dll", "SystemTimeToVariantTime"),
    ("oleaut32.dll", "VarDateFromUdate"),
    ("oleaut32.dll", "VarDateFromUdateEx"),
    ("oleaut32.dll", "VarUdateFromDate"),
    ("oleaut32.dll", "VariantTimeToSystemTime"),
    ("oleaut32.dll", "DosDateTimeToVariantTime"),
    ("oleaut32.dll", "VariantTimeToDosDateTime"),
    ("oleaut32.dll", "SafeArrayRedim"),
    ("oleaut32.dll", "SafeArrayCopyData"),
    ("oleaut32.dll", "VectorFromBstr"),
    ("oleaut32.dll", "BstrFromVector"),
    ("oleaut32.dll", "VarBstrCat"),
    ("oleaut32.dll", "VarBstrCmp"),
    ("oleaut32.dll", "SysStringByteLen"),
    ("oleaut32.dll", "SysAllocStringByteLen"),
    ("oleaut32.dll", "SysFreeString"),
    ("propsys.dll", "PSRefreshPropertySchema"),
    ("propsys.dll", "PSRegisterPropertySchema"),
    ("propsys.dll", "PSUnregisterPropertySchema"),
    ("propsys.dll", "PSGetPropertyKeyFromName"),
    ("propsys.dll", "PSGetPropertyDescription"),
    ("propsys.dll", "PSGetPropertyDescriptionByName"),
    ("propsys.dll", "PSGetPropertyDescriptionListFromString"),
    ("propsys.dll", "PSEnumeratePropertyDescriptions"),
    ("propsys.dll", "PSGetPropertySystem"),
    ("propsys.dll", "DllGetClassObject"),
    ("propsys.dll", "DllCanUnloadNow"),
    ("msxml3.dll", "DllGetClassObject"),
    ("msxml3.dll", "DllCanUnloadNow"),
    ("msxml6.dll", "DllGetClassObject"),
    ("msxml6.dll", "DllCanUnloadNow"),
    ("propsys.dll", "PSCreateMemoryPropertyStore"),
    ("shell32.dll", "SHAddToRecentDocs"),
    ("shell32.dll", "SHGetFolderPathA"),
    ("shell32.dll", "SHGetFolderPathAndSubDirA"),
    ("shell32.dll", "SHGetFolderPathAndSubDirW"),
    ("shell32.dll", "SHGetFolderPathW"),
    ("shell32.dll", "SHGetSpecialFolderPathW"),
    ("shell32.dll", "SHGetSpecialFolderPathA"),
    ("shell32.dll", "SHGetKnownFolderPath"),
    ("shell32.dll", "SHGetNameFromIDList"),
    ("shell32.dll", "SHCreateItemFromParsingName"),
    ("shell32.dll", "SHCreateItemFromIDList"),
    ("shell32.dll", "SHCreateItemWithParent"),
    ("shell32.dll", "SHCreateShellItem"),
    ("shell32.dll", "SHCreateItemInKnownFolder"),
    ("shell32.dll", "SHCreateItemFromRelativeName"),
    ("shell32.dll", "SHCreateShellItemArrayFromIDLists"),
    ("shell32.dll", "SHCreateShellItemArray"),
    ("shell32.dll", "SHCreateShellItemArrayFromShellItem"),
    ("shell32.dll", "SHCreateShellItemArrayFromDataObject"),
    ("shell32.dll", "SHGetPropertyStoreFromParsingName"),
    ("propsys.dll", "SHGetPropertyStoreFromParsingName"),
    ("shell32.dll", "SHGetIDListFromObject"),
    ("shell32.dll", "SHGetItemFromObject"),
    ("shell32.dll", "SHGetItemFromDataObject"),
    ("shell32.dll", "SHGetPathFromIDListA"),
    ("shell32.dll", "SHGetPathFromIDListW"),
    ("shell32.dll", "SHGetPathFromIDListEx"),
    ("shell32.dll", "SHGetKnownFolderIDList"),
    ("shell32.dll", "SHGetSpecialFolderLocation"),
    ("shell32.dll", "SHGetFolderLocation"),
    ("shell32.dll", "DragQueryFileA"),
    ("shell32.dll", "DragQueryFileW"),
    ("shell32.dll", "DragQueryPoint"),
    ("shell32.dll", "DragAcceptFiles"),
    ("shell32.dll", "DragFinish"),
    ("shell32.dll", "MessageBeepStub"),
    ("shell32.dll", "LookupAccountSidWStub"),
    ("advapi32.dll", "SetAclInformation"),
    ("advapi32.dll", "GetWindowsAccountDomainSid"),
    ("advapi32.dll", "EqualDomainSid"),
    ("advapi32.dll", "CreateWellKnownSid"),
    ("advapi32.dll", "IsWellKnownSid"),
    ("advapi32.dll", "InitializeSid"),
    ("advapi32.dll", "EqualPrefixSid"),
    ("advapi32.dll", "GetSidIdentifierAuthority"),
    ("advapi32.dll", "GetSidLengthRequired"),
    ("advapi32.dll", "GetSidSubAuthority"),
    ("advapi32.dll", "GetSidSubAuthorityCount"),
    ("advapi32.dll", "ConvertSidToStringSidA"),
    ("advapi32.dll", "ConvertSidToStringSidW"),
    ("advapi32.dll", "ConvertStringSidToSidA"),
    ("advapi32.dll", "ConvertStringSidToSidW"),
    ("advapi32.dll", "CopySid"),
    ("advapi32.dll", "GetAce"),
    ("advapi32.dll", "GetLengthSid"),
    ("advapi32.dll", "IsValidAcl"),
    ("advapi32.dll", "IsValidSid"),
    ("advapi32.dll", "GetAclInformation"),
    ("advapi32.dll", "DeleteAce"),
    ("advapi32.dll", "FindFirstFreeAce"),
    ("advapi32.dll", "AddAccessAllowedAce"),
    ("advapi32.dll", "AddAccessAllowedAceEx"),
    ("advapi32.dll", "AddAccessDeniedAce"),
    ("advapi32.dll", "AddAccessDeniedAceEx"),
    ("advapi32.dll", "AddAccessAllowedObjectAce"),
    ("advapi32.dll", "AddAccessDeniedObjectAce"),
    ("advapi32.dll", "AddAuditAccessObjectAce"),
    ("advapi32.dll", "AddAuditAccessAce"),
    ("advapi32.dll", "AddAuditAccessAceEx"),
    ("advapi32.dll", "AddMandatoryAce"),
    ("advapi32.dll", "MapGenericMask"),
    ("advapi32.dll", "AddAce"),
    ("advapi32.dll", "MakeSelfRelativeSD"),
    ("advapi32.dll", "GetSecurityDescriptorRMControl"),
    ("advapi32.dll", "SetSecurityDescriptorRMControl"),
    ("advapi32.dll", "GetSecurityDescriptorOwner"),
    ("advapi32.dll", "GetSecurityDescriptorGroup"),
    ("advapi32.dll", "GetSecurityDescriptorDacl"),
    ("advapi32.dll", "GetSecurityDescriptorSacl"),
    ("advapi32.dll", "GetSecurityDescriptorControl"),
    ("advapi32.dll", "IsValidSecurityDescriptor"),
    ("advapi32.dll", "SetSecurityDescriptorOwner"),
    ("advapi32.dll", "SetSecurityDescriptorGroup"),
    ("advapi32.dll", "SetSecurityDescriptorSacl"),
    ("advapi32.dll", "GetSecurityDescriptorLength"),
    ("advapi32.dll", "SetSecurityDescriptorControl"),
    ("advapi32.dll", "MakeAbsoluteSD"),
    ("advapi32.dll", "LookupAccountSidW"),
    ("advapi32.dll", "LookupAccountSidA"),
    ("advapi32.dll", "LookupAccountNameA"),
    ("advapi32.dll", "LookupAccountNameW"),
    ("advapi32.dll", "LookupAccountSidLocalA"),
    ("advapi32.dll", "LookupAccountSidLocalW"),
    ("user32.dll", "MessageBeep"),
    ("kernel32.dll", "FindFirstStreamW"),
    ("kernel32.dll", "FindNextStreamW"),
    ("kernel32.dll", "FindClose"),
    ("shell32.dll", "FindFirstStreamWStub"),
    ("shell32.dll", "FindNextStreamWStub"),
    ("shfolder.dll", "SHGetFolderPathA"),
    ("shfolder.dll", "SHGetFolderPathW"),
    ("kernel32.dll", "IsWow64Process"),
    ("kernel32.dll", "IsWow64Process2"),
    ("kernel32.dll", "GetSystemWow64DirectoryW"),
    ("kernel32.dll", "GetSystemWow64DirectoryA"),
    ("advapi32.dll", "RegDeleteKeyA"),
    ("advapi32.dll", "RegDeleteKeyW"),
    ("advapi32.dll", "RegDeleteKeyExW"),
    ("advapi32.dll", "RegDeleteKeyExA"),
    ("kernel32.dll", "Wow64DisableWow64FsRedirection"),
    ("kernel32.dll", "Wow64EnableWow64FsRedirection"),
    ("kernel32.dll", "Wow64RevertWow64FsRedirection"),
    ("kernel32.dll", "GetUserDefaultUILanguage"),
    ("kernel32.dll", "GetThreadUILanguage"),
    ("kernel32.dll", "GetProcessPreferredUILanguages"),
    ("kernel32.dll", "GetUserPreferredUILanguages"),
    ("kernel32.dll", "GetSystemPreferredUILanguages"),
    ("kernel32.dll", "SetProcessPreferredUILanguages"),
    ("kernel32.dll", "GetThreadPreferredUILanguages"),
    ("kernel32.dll", "SetThreadPreferredUILanguages"),
    ("kernel32.dll", "GetNativeSystemInfo"),
    ("kernel32.dll", "CompareStringOrdinal"),
    ("kernel32.dll", "VerSetConditionMask"),
    ("user32.dll", "DefWindowProcW"),
    ("user32.dll", "DefDlgProcA"),
    ("user32.dll", "DefDlgProcW"),
    ("msi.dll", "MsiSourceListAddSourceExW"),
    ("msi.dll", "MsiQueryProductStateA"),
    ("msi.dll", "MsiQueryProductStateW"),
    ("crypt32.dll", "CryptProtectMemory"),
    ("crypt32.dll", "CryptUnprotectMemory"),
    ("ole32.dll", "CoIncrementMTAUsage"),
    ("ole32.dll", "CoDecrementMTAUsage"),
    ("combase.dll", "CoIncrementMTAUsage"),
    ("combase.dll", "CoDecrementMTAUsage"),
    ("ole32.dll", "CoGetCurrentProcess"),
    ("ole32.dll", "CoGetObjectContext"),
    ("combase.dll", "CoGetObjectContext"),
    ("ole32.dll", "CoGetCurrentLogicalThreadId"),
    ("combase.dll", "CoGetCurrentLogicalThreadId"),
    ("ole32.dll", "CoGetApartmentType"),
    ("ole32.dll", "CoGetContextToken"),
    ("ole32.dll", "CoAddRefServerProcess"),
    ("ole32.dll", "CoReleaseServerProcess"),
    ("combase.dll", "CoGetCurrentProcess"),
    ("combase.dll", "CoGetApartmentType"),
    ("combase.dll", "CoGetContextToken"),
    ("ole32.dll", "CoFileTimeNow"),
    ("combase.dll", "CoFileTimeNow"),
    ("ole32.dll", "CoDosDateTimeToFileTime"),
    ("ole32.dll", "CoFileTimeToDosDateTime"),
    ("ole32.dll", "CoCreateGuid"),
    ("combase.dll", "CoCreateGuid"),
    ("ole32.dll", "CoCreateInstance"),
    ("combase.dll", "CoCreateInstance"),
    ("ole32.dll", "CoGetClassObject"),
    ("combase.dll", "CoGetClassObject"),
    ("ole32.dll", "StringFromGUID2"),
    ("combase.dll", "StringFromGUID2"),
    ("ole32.dll", "StringFromCLSID"),
    ("combase.dll", "StringFromCLSID"),
    ("ole32.dll", "StringFromIID"),
    ("combase.dll", "StringFromIID"),
    ("ole32.dll", "CLSIDFromString"),
    ("combase.dll", "CLSIDFromString"),
    ("ole32.dll", "IIDFromString"),
    ("combase.dll", "IIDFromString"),
    ("ole32.dll", "CLSIDFromProgID"),
    ("ole32.dll", "CLSIDFromProgIDEx"),
    ("combase.dll", "CLSIDFromProgID"),
    ("combase.dll", "CLSIDFromProgIDEx"),
    ("ole32.dll", "ProgIDFromCLSID"),
    ("combase.dll", "ProgIDFromCLSID"),
    ("ole32.dll", "CoGetTreatAsClass"),
    ("ole32.dll", "CoTreatAsClass"),
    ("combase.dll", "CoGetTreatAsClass"),
    ("combase.dll", "CoTreatAsClass"),
    ("shell32.dll", "SHGetMalloc"),
    ("ole32.dll", "CoGetMalloc"),
    ("combase.dll", "CoGetMalloc"),
    ("ole32.dll", "CoTaskMemAlloc"),
    ("combase.dll", "CoTaskMemAlloc"),
    ("ole32.dll", "CoTaskMemRealloc"),
    ("combase.dll", "CoTaskMemRealloc"),
    ("ole32.dll", "CoTaskMemFree"),
    ("combase.dll", "CoTaskMemFree"),
    ("ole32.dll", "CoUninitialize"),
    ("combase.dll", "CoUninitialize"),
    ("ole32.dll", "CoInitializeSecurity"),
    ("combase.dll", "CoInitializeSecurity"),
    ("ole32.dll", "CoInitializeEx"),
    ("combase.dll", "CoInitializeEx"),
    ("ole32.dll", "CreateILockBytesOnHGlobal"),
    ("pathcch.dll", "PathCchAddBackslash"),
    ("pathcch.dll", "PathCchAddBackslashEx"),
    ("pathcch.dll", "PathCchRemoveBackslash"),
    ("pathcch.dll", "PathCchRemoveBackslashEx"),
    ("pathcch.dll", "PathCchFindExtension"),
    ("pathcch.dll", "PathAllocCanonicalize"),
    ("pathcch.dll", "PathAllocCombine"),
    ("pathcch.dll", "PathCchCombineEx"),
    ("pathcch.dll", "PathCchAppendEx"),
    ("pathcch.dll", "PathCchCanonicalizeEx"),
    ("pathcch.dll", "PathCchCombine"),
    ("pathcch.dll", "PathCchAppend"),
    ("pathcch.dll", "PathCchCanonicalize"),
    ("pathcch.dll", "PathCchAddExtension"),
    ("pathcch.dll", "PathCchRemoveExtension"),
    ("pathcch.dll", "PathCchRenameExtension"),
    ("pathcch.dll", "PathIsUNCEx"),
    ("shlwapi.dll", "StrCpyNXA"),
    ("shlwapi.dll", "StrCpyNXW"),
    ("shlwapi.dll", "StrCpyNW"),
    ("shlwapi.dll", "StrCatW"),
    ("shlwapi.dll", "StrCpyW"),
    ("shlwapi.dll", "StrNCatA"),
    ("shlwapi.dll", "StrNCatW"),
    ("shlwapi.dll", "StrFormatByteSizeA"),
    ("shlwapi.dll", "StrFormatByteSize64A"),
    ("shlwapi.dll", "StrFormatByteSizeW"),
    ("shlwapi.dll", "StrFormatByteSizeEx"),
    ("shlwapi.dll", "StrFromTimeIntervalA"),
    ("shlwapi.dll", "StrFromTimeIntervalW"),
    ("shlwapi.dll", "StrFormatKBSizeA"),
    ("shlwapi.dll", "StrFormatKBSizeW"),
    ("shlwapi.dll", "StrCatBuffA"),
    ("shlwapi.dll", "StrCatBuffW"),
    ("shlwapi.dll", "StrCatChainW"),
    ("shlwapi.dll", "SHTruncateString"),
    ("shlwapi.dll", "StrTrimA"),
    ("shlwapi.dll", "StrTrimW"),
    ("shlwapi.dll", "StrSpnA"),
    ("shlwapi.dll", "StrSpnW"),
    ("shlwapi.dll", "StrCSpnA"),
    ("shlwapi.dll", "StrCSpnW"),
    ("shlwapi.dll", "StrCSpnIA"),
    ("shlwapi.dll", "StrCSpnIW"),
    ("shlwapi.dll", "StrPBrkA"),
    ("shlwapi.dll", "StrPBrkW"),
    ("shlwapi.dll", "StrRStrIA"),
    ("shlwapi.dll", "StrRStrIW"),
    ("shlwapi.dll", "StrRChrA"),
    ("shlwapi.dll", "StrRChrIA"),
    ("shlwapi.dll", "StrRChrW"),
    ("shlwapi.dll", "StrRChrIW"),
    ("shlwapi.dll", "StrChrA"),
    ("shlwapi.dll", "StrChrIA"),
    ("shlwapi.dll", "StrChrW"),
    ("shlwapi.dll", "StrChrIW"),
    ("shlwapi.dll", "StrChrNW"),
    ("shlwapi.dll", "StrChrNIW"),
    ("shlwapi.dll", "StrStrA"),
    ("shlwapi.dll", "StrStrIA"),
    ("shlwapi.dll", "StrStrW"),
    ("shlwapi.dll", "StrStrIW"),
    ("shlwapi.dll", "StrStrNW"),
    ("shlwapi.dll", "StrStrNIW"),
    ("shlwapi.dll", "StrCmpNA"),
    ("shlwapi.dll", "StrCmpNW"),
    ("shlwapi.dll", "StrCmpNIA"),
    ("shlwapi.dll", "StrCmpNIW"),
    ("shlwapi.dll", "StrCmpNCA"),
    ("shlwapi.dll", "StrCmpNCW"),
    ("shlwapi.dll", "StrCmpNICA"),
    ("shlwapi.dll", "StrCmpNICW"),
    ("shlwapi.dll", "StrCmpCA"),
    ("shlwapi.dll", "StrCmpCW"),
    ("shlwapi.dll", "StrCmpICA"),
    ("shlwapi.dll", "StrCmpICW"),
    ("shlwapi.dll", "StrCmpW"),
    ("shlwapi.dll", "StrCmpIW"),
    ("shlwapi.dll", "ChrCmpIA"),
    ("shlwapi.dll", "ChrCmpIW"),
    ("shlwapi.dll", "StrIsIntlEqualA"),
    ("shlwapi.dll", "StrIsIntlEqualW"),
    ("shlwapi.dll", "StrCmpLogicalW"),
    ("shlwapi.dll", "PathIsUNCServerA"),
    ("shlwapi.dll", "PathIsUNCServerW"),
    ("shlwapi.dll", "PathIsUNCServerShareA"),
    ("shlwapi.dll", "PathIsUNCServerShareW"),
    ("shlwapi.dll", "PathStripToRootA"),
    ("shlwapi.dll", "PathStripToRootW"),
    ("shlwapi.dll", "PathStripPathA"),
    ("shlwapi.dll", "PathStripPathW"),
    ("shlwapi.dll", "PathCanonicalizeA"),
    ("shlwapi.dll", "PathCanonicalizeW"),
    ("shlwapi.dll", "PathCombineA"),
    ("shlwapi.dll", "PathCombineW"),
    ("shlwapi.dll", "PathAppendA"),
    ("shlwapi.dll", "PathAppendW"),
    ("shlwapi.dll", "PathGetArgsA"),
    ("shlwapi.dll", "PathGetArgsW"),
    ("shlwapi.dll", "PathRemoveArgsA"),
    ("shlwapi.dll", "PathRemoveArgsW"),
    ("shlwapi.dll", "PathQuoteSpacesA"),
    ("shlwapi.dll", "PathQuoteSpacesW"),
    ("shlwapi.dll", "PathRemoveBlanksA"),
    ("shlwapi.dll", "PathRemoveBlanksW"),
    ("shlwapi.dll", "PathParseIconLocationA"),
    ("shlwapi.dll", "PathParseIconLocationW"),
    ("shlwapi.dll", "PathUnquoteSpacesA"),
    ("shlwapi.dll", "PathUnquoteSpacesW"),
    ("shlwapi.dll", "PathFindNextComponentA"),
    ("shlwapi.dll", "PathFindNextComponentW"),
    ("shlwapi.dll", "PathBuildRootA"),
    ("shlwapi.dll", "PathBuildRootW"),
    ("shlwapi.dll", "PathSkipLeadingSlashesA"),
    ("shlwapi.dll", "PathRelativePathToA"),
    ("shlwapi.dll", "PathRelativePathToW"),
    ("shlwapi.dll", "PathCommonPrefixA"),
    ("shlwapi.dll", "PathCommonPrefixW"),
    ("shlwapi.dll", "PathIsPrefixA"),
    ("shlwapi.dll", "PathIsPrefixW"),
    ("shlwapi.dll", "PathIsSameRootA"),
    ("shlwapi.dll", "PathIsSameRootW"),
    ("shlwapi.dll", "PathGetCharTypeA"),
    ("shlwapi.dll", "PathGetCharTypeW"),
    ("shlwapi.dll", "PathIsValidCharA"),
    ("shlwapi.dll", "PathIsValidCharW"),
    ("shlwapi.dll", "PathGetDriveNumberA"),
    ("shlwapi.dll", "PathGetDriveNumberW"),
    ("shlwapi.dll", "PathUndecorateA"),
    ("shlwapi.dll", "PathUndecorateW"),
    ("shlwapi.dll", "PathFindSuffixArrayA"),
    ("shlwapi.dll", "PathFindSuffixArrayW"),
    ("shlwapi.dll", "PathIsContentTypeA"),
    ("shlwapi.dll", "PathIsContentTypeW"),
    ("shlwapi.dll", "PathSetDlgItemPathA"),
    ("shlwapi.dll", "PathSetDlgItemPathW"),
    ("shlwapi.dll", "PathCompactPathA"),
    ("shlwapi.dll", "PathCompactPathW"),
    ("shlwapi.dll", "PathCompactPathExA"),
    ("shlwapi.dll", "PathCompactPathExW"),
    ("shlwapi.dll", "PathFindExtensionA"),
    ("shlwapi.dll", "PathFindExtensionW"),
    ("shlwapi.dll", "PathRemoveExtensionA"),
    ("shlwapi.dll", "PathRemoveExtensionW"),
    ("shlwapi.dll", "PathRenameExtensionA"),
    ("shlwapi.dll", "PathRenameExtensionW"),
    ("shlwapi.dll", "PathAddExtensionA"),
    ("shlwapi.dll", "PathAddExtensionW"),
    ("shlwapi.dll", "PathFindFileNameA"),
    ("shlwapi.dll", "PathFindFileNameW"),
    ("shlwapi.dll", "PathIsRelativeA"),
    ("shlwapi.dll", "PathIsRelativeW"),
    ("shlwapi.dll", "PathFileExistsA"),
    ("shlwapi.dll", "PathFileExistsW"),
    ("shlwapi.dll", "PathMakePrettyA"),
    ("shlwapi.dll", "PathMakePrettyW"),
    ("shlwapi.dll", "PathIsLFNFileSpecA"),
    ("shlwapi.dll", "PathIsLFNFileSpecW"),
    ("shlwapi.dll", "PathIsFileSpecA"),
    ("shlwapi.dll", "PathIsFileSpecW"),
    ("shlwapi.dll", "PathIsDirectoryA"),
    ("shlwapi.dll", "PathIsDirectoryEmptyA"),
    ("shlwapi.dll", "PathIsDirectoryEmptyW"),
    ("shlwapi.dll", "PathFileExistsAndAttributesA"),
    ("shlwapi.dll", "PathFileExistsAndAttributesW"),
    ("shlwapi.dll", "PathMakeSystemFolderA"),
    ("shlwapi.dll", "PathMakeSystemFolderW"),
    ("shlwapi.dll", "PathUnmakeSystemFolderA"),
    ("shlwapi.dll", "PathUnmakeSystemFolderW"),
    ("shlwapi.dll", "PathIsSystemFolderA"),
    ("shlwapi.dll", "PathIsSystemFolderW"),
    ("shlwapi.dll", "PathIsDirectoryW"),
    ("shlwapi.dll", "PathMatchSpecExA"),
    ("shlwapi.dll", "PathMatchSpecExW"),
    ("shlwapi.dll", "PathFileExistsDefExtA"),
    ("shlwapi.dll", "PathFileExistsDefExtW"),
    ("shlwapi.dll", "PathFindOnPathExA"),
    ("shlwapi.dll", "PathFindOnPathExW"),
    ("shlwapi.dll", "PathFindOnPathA"),
    ("shlwapi.dll", "PathFindOnPathW"),
    ("shlwapi.dll", "PathSearchAndQualifyA"),
    ("shlwapi.dll", "PathSearchAndQualifyW"),
    ("shlwapi.dll", "PathMatchSpecA"),
    ("shlwapi.dll", "PathMatchSpecW"),
    ("shlwapi.dll", "PathAddBackslashA"),
    ("shlwapi.dll", "PathAddBackslashW"),
    ("shlwapi.dll", "PathRemoveBackslashA"),
    ("shlwapi.dll", "PathRemoveBackslashW"),
    ("shlwapi.dll", "PathIsUNCA"),
    ("shlwapi.dll", "PathIsUNCW"),
    ("pathcch.dll", "PathCchIsRoot"),
    ("shlwapi.dll", "PathIsRootA"),
    ("shlwapi.dll", "PathIsRootW"),
    ("pathcch.dll", "PathCchSkipRoot"),
    ("pathcch.dll", "PathCchStripPrefix"),
    ("pathcch.dll", "PathCchRemoveFileSpec"),
    ("pathcch.dll", "PathCchStripToRoot"),
    ("shlwapi.dll", "PathRemoveFileSpecA"),
    ("shlwapi.dll", "PathRemoveFileSpecW"),
    ("shlwapi.dll", "PathSkipRootA"),
    ("shlwapi.dll", "PathSkipRootW"),
    ("shlwapi.dll", "SHCreateStreamOnFileA"),
    ("shcore.dll", "SHCreateStreamOnFileA"),
    ("shlwapi.dll", "SHCreateStreamOnFileW"),
    ("shcore.dll", "SHCreateStreamOnFileW"),
    ("shlwapi.dll", "SHCreateStreamOnFileEx"),
    ("shcore.dll", "SHCreateStreamOnFileEx"),
    ("shlwapi.dll", "SHOpenRegStreamA"),
    ("shlwapi.dll", "SHOpenRegStreamW"),
    ("shcore.dll", "SHOpenRegStreamA"),
    ("shcore.dll", "SHOpenRegStreamW"),
    ("shlwapi.dll", "SHOpenRegStream2A"),
    ("shlwapi.dll", "SHOpenRegStream2W"),
    ("shcore.dll", "SHOpenRegStream2A"),
    ("shcore.dll", "SHOpenRegStream2W"),
    ("shell32.dll", "SHGetDesktopFolder"),
    ("shell32.dll", "SHBindToParent"),
    ("shell32.dll", "SHBindToFolderIDListParent"),
    ("shell32.dll", "ILAppendID"),
    ("shcore.dll", "PathIsNetworkPathA"),
    ("shlwapi.dll", "ParseURLA"),
    ("shlwapi.dll", "ParseURLW"),
    ("shcore.dll", "PathIsNetworkPathW"),
    ("shcore.dll", "PathBuildRootW"),
    ("shcore.dll", "PathBuildRootA"),
    ("shcore.dll", "IsNetDrive"),
    ("shlwapi.dll", "PathIsNetworkPathA"),
    ("shlwapi.dll", "PathIsNetworkPathW"),
    ("shell32.dll", "IsNetDrive"),
    ("shell32.dll", "ILCreateFromPathA"),
    ("shell32.dll", "ILCreateFromPathW"),
    ("shell32.dll", "SHILCreateFromPath"),
    ("shell32.dll", "SHParseDisplayName"),
    ("shell32.dll", "ILFindLastID"),
    ("shell32.dll", "ILRemoveLastID"),
    ("shell32.dll", "ILClone"),
    ("shell32.dll", "ILCloneFirst"),
    ("shell32.dll", "ILCombine"),
    ("shell32.dll", "ILGetNext"),
    ("shell32.dll", "ILFree"),
    ("shell32.dll", "ILIsEqual"),
    ("shell32.dll", "ILIsParent"),
    ("shell32.dll", "ILFindChild"),
    ("shell32.dll", "ILGetSize"),
    ("shell32.dll", "ILLoadFromStream"),
    ("shell32.dll", "ILSaveToStream"),
    ("shlwapi.dll", "IStream_ReadPidl"),
    ("shlwapi.dll", "IStream_WritePidl"),
    ("shcore.dll", "GetProcessReference"),
    ("shcore.dll", "SetProcessReference"),
    ("shcore.dll", "StrRetToStrW"),
    ("shcore.dll", "StrRetToBSTR"),
    ("shcore.dll", "StrRetToBufW"),
    ("shlwapi.dll", "StrRetToStrA"),
    ("shlwapi.dll", "StrRetToBufA"),
    ("shlwapi.dll", "StrRetToStrW"),
    ("shlwapi.dll", "StrRetToBSTR"),
    ("shlwapi.dll", "StrRetToBufW"),
    ("shcore.dll", "SHAnsiToUnicode"),
    ("shcore.dll", "SHUnicodeToAnsi"),
    ("shcore.dll", "SHAnsiToAnsi"),
    ("shlwapi.dll", "SHAnsiToAnsi"),
    ("shlwapi.dll", "SHUnicodeToUnicode"),
    ("shcore.dll", "SHUnicodeToUnicode"),
    ("shcore.dll", "SHUnicodeToAnsiCP"),
    ("shcore.dll", "SHAnsiToUnicodeCP"),
    ("shlwapi.dll", "SHAnsiToUnicode"),
    ("shlwapi.dll", "SHUnicodeToAnsi"),
    ("shlwapi.dll", "SHUnicodeToAnsiCP"),
    ("shlwapi.dll", "SHAnsiToUnicodeCP"),
    ("shcore.dll", "SHRegDuplicateHKey"),
    ("shcore.dll", "SHDeleteKeyA"),
    ("shcore.dll", "SHDeleteKeyW"),
    ("shlwapi.dll", "SHDeleteKeyA"),
    ("shlwapi.dll", "SHDeleteKeyW"),
    ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegSetValueExW"),
    ("advapi32.dll", "RegQueryValueExW"),
    ("advapi32.dll", "RegDeleteValueW"),
    ("advapi32.dll", "RegCloseKey"),
    ("advapi32.dll", "RegNotifyChangeKeyValue"),
    ("advapi32.dll", "RegQueryValueExA"),
    ("advapi32.dll", "RegDeleteValueA"),
    ("advapi32.dll", "RegQueryInfoKeyA"),
    ("advapi32.dll", "RegQueryInfoKeyW"),
    ("advapi32.dll", "RegEnumKeyA"),
    ("advapi32.dll", "RegEnumKeyW"),
    ("advapi32.dll", "RegEnumKeyExA"),
    ("advapi32.dll", "RegEnumKeyExW"),
    ("advapi32.dll", "RegEnumValueA"),
    ("advapi32.dll", "RegEnumValueW"),
    ("advapi32.dll", "RegSetKeyValueA"),
    ("advapi32.dll", "RegSetKeyValueW"),
    ("advapi32.dll", "RegDeleteKeyValueA"),
    ("advapi32.dll", "RegDeleteKeyValueW"),
    ("advapi32.dll", "RegQueryMultipleValuesA"),
    ("advapi32.dll", "RegQueryMultipleValuesW"),
    ("advapi32.dll", "RegFlushKey"),
    ("advapi32.dll", "RegOpenCurrentUser"),
    ("advapi32.dll", "RegOpenKeyA"),
    ("advapi32.dll", "RegOpenKeyW"),
    ("advapi32.dll", "RegOpenKeyExA"),
    ("advapi32.dll", "RegOpenKeyExW"),
    ("advapi32.dll", "RegCreateKeyA"),
    ("advapi32.dll", "RegCreateKeyW"),
    ("advapi32.dll", "RegCreateKeyExA"),
    ("advapi32.dll", "RegCreateKeyExW"),
    ("advapi32.dll", "RegGetValueA"),
    ("advapi32.dll", "RegGetValueW"),
    ("advapi32.dll", "RegDeleteTreeA"),
    ("advapi32.dll", "RegDeleteTreeW"),
    ("shlwapi.dll", "SHGetValueA"),
    ("shlwapi.dll", "SHSetValueA"),
    ("shlwapi.dll", "SHDeleteValueA"),
    ("shlwapi.dll", "SHQueryValueExA"),
    ("shcore.dll", "SHGetValueA"),
    ("shcore.dll", "SHSetValueA"),
    ("shcore.dll", "SHDeleteValueA"),
    ("shcore.dll", "SHQueryValueExA"),
    ("shlwapi.dll", "SHRegGetPathA"),
    ("shlwapi.dll", "SHRegGetPathW"),
    ("shlwapi.dll", "SHRegSetPathA"),
    ("shlwapi.dll", "SHRegSetPathW"),
    ("shlwapi.dll", "PathUnExpandEnvStringsA"),
    ("shlwapi.dll", "PathUnExpandEnvStringsW"),
    ("shcore.dll", "SHRegGetPathA"),
    ("shcore.dll", "SHRegGetPathW"),
    ("shcore.dll", "SHRegSetPathA"),
    ("shcore.dll", "SHRegSetPathW"),
    ("shlwapi.dll", "SHRegGetIntW"),
    ("shlwapi.dll", "StrToIntA"),
    ("shlwapi.dll", "StrToIntW"),
    ("shlwapi.dll", "StrToIntExA"),
    ("shlwapi.dll", "StrToIntExW"),
    ("shlwapi.dll", "StrToInt64ExA"),
    ("shlwapi.dll", "StrToInt64ExW"),
    ("shcore.dll", "SHRegGetIntW"),
    ("shlwapi.dll", "SHRegGetUSValueA"),
    ("shlwapi.dll", "SHRegGetUSValueW"),
    ("shlwapi.dll", "SHRegGetBoolUSValueA"),
    ("shlwapi.dll", "SHRegGetBoolUSValueW"),
    ("shlwapi.dll", "SHRegGetValueW"),
    ("shlwapi.dll", "SHRegGetValueA"),
    ("shcore.dll", "SHRegGetValueFromHKCUHKLM"),
    ("shell32.dll", "SHRegGetValueFromHKCUHKLM"),
    ("shlwapi.dll", "SHGetValueW"),
    ("shlwapi.dll", "SHSetValueW"),
    ("shlwapi.dll", "SHDeleteValueW"),
    ("shlwapi.dll", "SHQueryValueExW"),
    ("shcore.dll", "SHGetValueW"),
    ("shcore.dll", "SHSetValueW"),
    ("shcore.dll", "SHDeleteValueW"),
    ("shcore.dll", "SHQueryValueExW"),
    ("shcore.dll", "SHCopyKeyA"),
    ("shcore.dll", "SHCopyKeyW"),
    ("shlwapi.dll", "SHCopyKeyA"),
    ("shlwapi.dll", "SHCopyKeyW"),
    ("shcore.dll", "SHDeleteEmptyKeyW"),
    ("shcore.dll", "SHDeleteEmptyKeyA"),
    ("shlwapi.dll", "SHRegDuplicateHKey"),
    ("shlwapi.dll", "SHDeleteEmptyKeyW"),
    ("shlwapi.dll", "SHDeleteEmptyKeyA"),
    ("shcore.dll", "SHStrDupA"),
    ("shcore.dll", "SHStrDupW"),
    ("shlwapi.dll", "StrDupA"),
    ("shlwapi.dll", "StrDupW"),
    ("shlwapi.dll", "SHStrDupA"),
    ("shlwapi.dll", "SHStrDupW"),
    ("shcore.dll", "SHCreateThread"),
    ("shcore.dll", "SHCreateThreadWithHandle"),
    ("shcore.dll", "SHReleaseThreadRef"),
    ("shlwapi.dll", "SHCreateThread"),
    ("shlwapi.dll", "SHCreateThreadWithHandle"),
    ("shlwapi.dll", "SHReleaseThreadRef"),
    ("shcore.dll", "SHCreateThreadRef"),
    ("shcore.dll", "SHGetThreadRef"),
    ("shcore.dll", "SHSetThreadRef"),
    ("shlwapi.dll", "SHCreateThreadRef"),
    ("shlwapi.dll", "SHGetThreadRef"),
    ("shlwapi.dll", "SHSetThreadRef"),
    ("shlwapi.dll", "_SHGetInstanceExplorer"),
    ("shell32.dll", "SHGetInstanceExplorer"),
    ("shell32.dll", "SHSetInstanceExplorer"),
    ("shcore.dll", "SHGlobalCounterGetValue"),
    ("shcore.dll", "SHGlobalCounterIncrement"),
    ("shcore.dll", "SHGlobalCounterDecrement"),
    ("shlwapi.dll", "SHGlobalCounterCreate"),
    ("shlwapi.dll", "SHGlobalCounterGetValue"),
    ("shlwapi.dll", "SHGlobalCounterIncrement"),
    ("shlwapi.dll", "SHGlobalCounterCreateNamedA"),
    ("shlwapi.dll", "SHGlobalCounterCreateNamedW"),
    ("shlwapi.dll", "SHGlobalCounterDecrement"),
    ("shcore.dll", "IUnknown_GetClassID"),
    ("shlwapi.dll", "IUnknown_GetClassID"),
    ("shlwapi.dll", "QISearch"),
    ("shlwapi.dll", "IUnknown_GetWindow"),
    ("shlwapi.dll", "IUnknown_AtomicRelease"),
    ("shlwapi.dll", "IUnknown_Set"),
    ("shlwapi.dll", "IUnknown_SetSite"),
    ("shlwapi.dll", "IUnknown_QueryService"),
    ("shlwapi.dll", "IUnknown_GetSite"),
    ("shlwapi.dll", "IStream_Copy"),
    ("shlwapi.dll", "IStream_Read"),
    ("shlwapi.dll", "IStream_Write"),
    ("shlwapi.dll", "IStream_Reset"),
    ("shlwapi.dll", "SHIsEmptyStream"),
    ("shlwapi.dll", "IStream_Size"),
    ("shcore.dll", "IUnknown_AtomicRelease"),
    ("shcore.dll", "IUnknown_Set"),
    ("shcore.dll", "IUnknown_SetSite"),
    ("shcore.dll", "IUnknown_QueryService"),
    ("shcore.dll", "IUnknown_GetSite"),
    ("shcore.dll", "IStream_Copy"),
    ("shcore.dll", "IStream_Read"),
    ("shcore.dll", "IStream_Write"),
    ("shcore.dll", "IStream_Reset"),
    ("shcore.dll", "SHIsEmptyStream"),
    ("shcore.dll", "IStream_Size"),
    ("shlwapi.dll", "SHCreateStreamWrapper"),
    ("shlwapi.dll", "SHCreateMemStream"),
    ("shcore.dll", "SHCreateMemStream"),
    ("ole32.dll", "CreateStreamOnHGlobal"),
    ("combase.dll", "CreateStreamOnHGlobal"),
    ("ole32.dll", "GetHGlobalFromStream"),
    ("combase.dll", "GetHGlobalFromStream"),
    ("ole32.dll", "GetHGlobalFromILockBytes"),
    ("gdiplus.dll", "NotificationHook"),
    ("gdiplus.dll", "NotificationUnhook"),
    ("kernel32.dll", "GetProductInfo"),
    ("ntdll.dll", "RtlIsCurrentProcess"),
    ("ntdll.dll", "RtlIsCurrentThread"),
    ("ntdll.dll", "RtlGetNtProductType"),
    ("ntdll.dll", "RtlGetProductInfo"),
    ("ntdll.dll", "RtlGetVersion"),
    ("ntdll.dll", "RtlValidateUnicodeString"),
    ("ntdll.dll", "RtlFindCharInUnicodeString"),
    ("ntdll.dll", "RtlHashUnicodeString"),
    ("ntdll.dll", "RtlUpcaseUnicodeString"),
    ("ntdll.dll", "RtlDowncaseUnicodeString"),
    ("ntdll.dll", "RtlUpcaseUnicodeChar"),
    ("ntdll.dll", "RtlDowncaseUnicodeChar"),
    ("ntdll.dll", "RtlCompareUnicodeStrings"),
    ("ntdll.dll", "RtlCompareUnicodeString"),
    ("ntdll.dll", "RtlEqualComputerName"),
    ("ntdll.dll", "RtlEqualDomainName"),
    ("ntdll.dll", "RtlAnsiCharToUnicodeChar"),
    ("ntdll.dll", "RtlIsTextUnicode"),
    ("ntdll.dll", "RtlEqualUnicodeString"),
    ("ntdll.dll", "RtlPrefixUnicodeString"),
    ("ntdll.dll", "RtlGUIDFromString"),
    ("ntdll.dll", "RtlStringFromGUID"),
    ("ntdll.dll", "RtlCharToInteger"),
    ("ntdll.dll", "RtlIntegerToChar"),
    ("ntdll.dll", "RtlLargeIntegerToChar"),
    ("ntdll.dll", "RtlInt64ToUnicodeString"),
    ("ntdll.dll", "RtlIntegerToUnicodeString"),
    ("ntdll.dll", "RtlUnicodeStringToInteger"),
    ("ntdll.dll", "RtlCopyUnicodeString"),
    ("ntdll.dll", "RtlAppendUnicodeToString"),
    ("ntdll.dll", "RtlAppendUnicodeStringToString"),
    ("ntdll.dll", "RtlAppendAsciizToString"),
    ("ntdll.dll", "RtlAppendStringToString"),
    ("ntdll.dll", "RtlCopyString"),
    ("ntdll.dll", "RtlUpperString"),
    ("ntdll.dll", "RtlUpperChar"),
    ("ntdll.dll", "RtlCompareString"),
    ("ntdll.dll", "RtlEqualString"),
    ("ntdll.dll", "RtlPrefixString"),
    ("ntdll.dll", "RtlInitAnsiString"),
    ("ntdll.dll", "RtlInitAnsiStringEx"),
    ("ntdll.dll", "RtlInitString"),
    ("ntdll.dll", "RtlInitUnicodeString"),
    ("ntdll.dll", "RtlInitUnicodeStringEx"),
    ("ntdll.dll", "RtlCreateUnicodeStringFromAsciiz"),
    ("ntdll.dll", "RtlCreateUnicodeString"),
    ("ntdll.dll", "RtlEraseUnicodeString"),
    ("ntdll.dll", "RtlDuplicateUnicodeString"),
    ("ntdll.dll", "RtlAnsiStringToUnicodeSize"),
    ("ntdll.dll", "RtlOemStringToUnicodeSize"),
    ("ntdll.dll", "RtlxAnsiStringToUnicodeSize"),
    ("ntdll.dll", "RtlxOemStringToUnicodeSize"),
    ("ntdll.dll", "RtlUnicodeStringToAnsiSize"),
    ("ntdll.dll", "RtlUnicodeStringToOemSize"),
    ("ntdll.dll", "RtlxUnicodeStringToAnsiSize"),
    ("ntdll.dll", "RtlxUnicodeStringToOemSize"),
    ("ntdll.dll", "RtlMultiByteToUnicodeN"),
    ("ntdll.dll", "RtlOemToUnicodeN"),
    ("ntdll.dll", "RtlUnicodeToMultiByteN"),
    ("ntdll.dll", "RtlUnicodeToOemN"),
    ("ntdll.dll", "RtlUTF8ToUnicodeN"),
    ("ntdll.dll", "RtlUnicodeToUTF8N"),
    ("ntdll.dll", "RtlAnsiStringToUnicodeString"),
    ("ntdll.dll", "RtlOemStringToUnicodeString"),
    ("ntdll.dll", "RtlUnicodeStringToAnsiString"),
    ("ntdll.dll", "RtlUnicodeStringToOemString"),
    ("ntdll.dll", "RtlMultiByteToUnicodeSize"),
    ("ntdll.dll", "RtlUpcaseUnicodeStringToAnsiString"),
    ("ntdll.dll", "RtlUpcaseUnicodeStringToOemString"),
    ("ntdll.dll", "RtlUpcaseUnicodeToMultiByteN"),
    ("ntdll.dll", "RtlUpcaseUnicodeToOemN"),
    ("ntdll.dll", "RtlUnicodeStringToCountedOemString"),
    ("ntdll.dll", "RtlUpcaseUnicodeStringToCountedOemString"),
    ("ntdll.dll", "RtlUnicodeToMultiByteSize"),
    ("ntdll.dll", "RtlFreeAnsiString"),
    ("ntdll.dll", "RtlFreeOemString"),
    ("ntdll.dll", "RtlFreeUnicodeString"),
    ("ntdll.dll", "RtlDosPathNameToNtPathName_U"),
    ("ntdll.dll", "RtlDosPathNameToRelativeNtPathName_U_WithStatus"),
    ("ntdll.dll", "RtlDeleteCriticalSection"),
    ("ntdll.dll", "RtlEnterCriticalSection"),
    ("ntdll.dll", "RtlInitializeCriticalSection"),
    ("ntdll.dll", "RtlInitializeCriticalSectionAndSpinCount"),
    ("ntdll.dll", "RtlInitializeCriticalSectionEx"),
    ("ntdll.dll", "RtlLeaveCriticalSection"),
    ("ntdll.dll", "RtlIsCriticalSectionLocked"),
    ("ntdll.dll", "RtlIsCriticalSectionLockedByThread"),
    ("ntdll.dll", "RtlTryEnterCriticalSection"),
    ("ntdll.dll", "RtlSetCriticalSectionSpinCount"),
    ("ntdll.dll", "RtlFreeHeap"),
    ("ntdll.dll", "RtlInitializeConditionVariable"),
    ("ntdll.dll", "RtlWakeConditionVariable"),
    ("ntdll.dll", "RtlWakeAllConditionVariable"),
    ("ntdll.dll", "RtlSleepConditionVariableCS"),
    ("ntdll.dll", "RtlWaitOnAddress"),
    ("ntdll.dll", "NtCreateSemaphore"),
    ("ntdll.dll", "ZwCreateSemaphore"),
    ("ntdll.dll", "NtOpenSemaphore"),
    ("ntdll.dll", "ZwOpenSemaphore"),
    ("ntdll.dll", "NtQuerySemaphore"),
    ("ntdll.dll", "ZwQuerySemaphore"),
    ("ntdll.dll", "NtCreateMutant"),
    ("ntdll.dll", "ZwCreateMutant"),
    ("ntdll.dll", "NtOpenMutant"),
    ("ntdll.dll", "ZwOpenMutant"),
    ("ntdll.dll", "NtReleaseMutant"),
    ("ntdll.dll", "ZwReleaseMutant"),
    ("ntdll.dll", "NtReleaseSemaphore"),
    ("ntdll.dll", "ZwReleaseSemaphore"),
    ("ntdll.dll", "NtCreateEvent"),
    ("ntdll.dll", "ZwCreateEvent"),
    ("ntdll.dll", "NtOpenEvent"),
    ("ntdll.dll", "ZwOpenEvent"),
    ("ntdll.dll", "NtQueryEvent"),
    ("ntdll.dll", "ZwQueryEvent"),
    ("ntdll.dll", "NtSetEvent"),
    ("ntdll.dll", "NtSetEventBoostPriority"),
    ("ntdll.dll", "ZwSetEventBoostPriority"),
    ("ntdll.dll", "ZwSetEvent"),
    ("ntdll.dll", "NtResetEvent"),
    ("ntdll.dll", "ZwResetEvent"),
    ("ntdll.dll", "NtClearEvent"),
    ("ntdll.dll", "ZwClearEvent"),
    ("ntdll.dll", "NtSignalAndWaitForSingleObject"),
    ("ntdll.dll", "ZwSignalAndWaitForSingleObject"),
    ("ntdll.dll", "NtWaitForSingleObject"),
    ("ntdll.dll", "NtWaitForMultipleObjects"),
    ("ntdll.dll", "NtDelayExecution"),
    ("ntdll.dll", "NtYieldExecution"),
    ("ntdll.dll", "ZwYieldExecution"),
    ("ntdll.dll", "ZwDelayExecution"),
    ("ntdll.dll", "NtQueryPerformanceCounter"),
    ("ntdll.dll", "NtQuerySystemTime"),
    ("ntdll.dll", "RtlMoveMemory"),
    ("ntdll.dll", "RtlFillMemory"),
    ("ntdll.dll", "RtlZeroMemory"),
    ("ntdll.dll", "RtlInitializeBitMap"),
    ("ntdll.dll", "RtlSetBits"),
    ("ntdll.dll", "RtlClearBits"),
    ("ntdll.dll", "RtlAreBitsSet"),
    ("ntdll.dll", "RtlAreBitsClear"),
    ("ntdll.dll", "RtlSetAllBits"),
    ("ntdll.dll", "RtlClearAllBits"),
    ("ntdll.dll", "RtlNumberOfSetBits"),
    ("ntdll.dll", "RtlFindLastBackwardRunClear"),
    ("ntdll.dll", "RtlFindLastBackwardRunSet"),
    ("ntdll.dll", "RtlFindClearRuns"),
    ("ntdll.dll", "RtlFindSetRuns"),
    ("ntdll.dll", "RtlFindNextForwardRunClear"),
    ("ntdll.dll", "RtlFindNextForwardRunSet"),
    ("ntdll.dll", "RtlFindLongestRunClear"),
    ("ntdll.dll", "RtlFindLongestRunSet"),
    ("ntdll.dll", "RtlFindClearBits"),
    ("ntdll.dll", "RtlFindSetBits"),
    ("ntdll.dll", "RtlFindClearBitsAndSet"),
    ("ntdll.dll", "RtlFindSetBitsAndClear"),
    ("ntdll.dll", "RtlNumberOfClearBits"),
    ("ntdll.dll", "RtlFindLeastSignificantBit"),
    ("ntdll.dll", "RtlFindMostSignificantBit"),
    ("ntdll.dll", "RtlCreateSecurityDescriptor"),
    ("ntdll.dll", "RtlLengthSecurityDescriptor"),
    ("ntdll.dll", "RtlValidSecurityDescriptor"),
    ("ntdll.dll", "RtlGetOwnerSecurityDescriptor"),
    ("ntdll.dll", "RtlGetGroupSecurityDescriptor"),
    ("ntdll.dll", "RtlGetSaclSecurityDescriptor"),
    ("ntdll.dll", "RtlGetDaclSecurityDescriptor"),
    ("ntdll.dll", "RtlSetOwnerSecurityDescriptor"),
    ("ntdll.dll", "RtlSetGroupSecurityDescriptor"),
    ("ntdll.dll", "RtlSetSaclSecurityDescriptor"),
    ("ntdll.dll", "RtlSetDaclSecurityDescriptor"),
    ("ntdll.dll", "RtlGetControlSecurityDescriptor"),
    ("ntdll.dll", "RtlSetControlSecurityDescriptor"),
    ("ntdll.dll", "RtlValidRelativeSecurityDescriptor"),
    ("ntdll.dll", "RtlSelfRelativeToAbsoluteSD"),
    ("ntdll.dll", "RtlCopySecurityDescriptor"),
    ("ntdll.dll", "RtlMakeSelfRelativeSD"),
    ("ntdll.dll", "RtlAbsoluteToSelfRelativeSD"),
    ("ntdll.dll", "RtlSetInformationAcl"),
    ("ntdll.dll", "RtlMapGenericMask"),
    ("ntdll.dll", "RtlAreAllAccessesGranted"),
    ("ntdll.dll", "RtlAreAnyAccessesGranted"),
    ("ntdll.dll", "RtlQueryInformationAcl"),
    ("ntdll.dll", "RtlCreateAcl"),
    ("ntdll.dll", "RtlValidAcl"),
    ("ntdll.dll", "RtlFirstFreeAce"),
    ("ntdll.dll", "RtlAddAccessAllowedAce"),
    ("ntdll.dll", "RtlAddAccessAllowedAceEx"),
    ("ntdll.dll", "RtlAddAccessDeniedAce"),
    ("ntdll.dll", "RtlAddAccessDeniedAceEx"),
    ("ntdll.dll", "RtlAddAccessAllowedObjectAce"),
    ("ntdll.dll", "RtlAddAccessDeniedObjectAce"),
    ("ntdll.dll", "RtlAddAuditAccessObjectAce"),
    ("ntdll.dll", "RtlAddAuditAccessAce"),
    ("ntdll.dll", "RtlAddAuditAccessAceEx"),
    ("ntdll.dll", "RtlAddAce"),
    ("ntdll.dll", "RtlDeleteAce"),
    ("ntdll.dll", "RtlGetAce"),
    ("ntdll.dll", "RtlConvertSidToUnicodeString"),
    ("ntdll.dll", "RtlAllocateAndInitializeSid"),
    ("ntdll.dll", "RtlFreeSid"),
    ("ntdll.dll", "RtlLengthRequiredSid"),
    ("ntdll.dll", "RtlLengthSid"),
    ("ntdll.dll", "RtlValidSid"),
    ("ntdll.dll", "RtlEqualSid"),
    ("ntdll.dll", "RtlEqualPrefixSid"),
    ("ntdll.dll", "RtlCopySid"),
    ("ntdll.dll", "RtlInitializeSid"),
    ("ntdll.dll", "RtlIdentifierAuthoritySid"),
    ("ntdll.dll", "RtlSubAuthorityCountSid"),
    ("ntdll.dll", "RtlSubAuthoritySid"),
    ("ntdll.dll", "RtlCopyLuid"),
    ("ntdll.dll", "RtlEqualLuid"),
    ("ntdll.dll", "RtlCopyLuidAndAttributesArray"),
    ("ntdll.dll", "RtlUniform"),
    ("ntdll.dll", "RtlComputeCrc32"),
    ("ntdll.dll", "RtlGetCurrentPeb"),
    ("ntdll.dll", "RtlGetNtGlobalFlags"),
    ("ntdll.dll", "RtlGetLastNtStatus"),
    ("ntdll.dll", "RtlGetLastWin32Error"),
    ("ntdll.dll", "RtlSetLastWin32Error"),
    ("ntdll.dll", "RtlRestoreLastWin32Error"),
    ("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus"),
    ("ntdll.dll", "RtlNtStatusToDosErrorNoTeb"),
    ("ntdll.dll", "RtlNtStatusToDosError"),
    ("ntdll.dll", "RtlCompareMemory"),
    ("ntdll.dll", "RtlCompareMemoryUlong"),
    ("ntdll.dll", "RtlFillMemoryUlong"),
    ("ntdll.dll", "RtlTimeToTimeFields"),
    ("ntdll.dll", "RtlTimeFieldsToTime"),
    ("ntdll.dll", "RtlTimeToElapsedTimeFields"),
    ("ntdll.dll", "RtlTimeToSecondsSince1970"),
    ("ntdll.dll", "RtlSecondsSince1970ToTime"),
    ("ntdll.dll", "RtlTimeToSecondsSince1980"),
    ("ntdll.dll", "RtlSecondsSince1980ToTime"),
    ("ntdll.dll", "RtlGetSystemTimePrecise"),
    ("ntdll.dll", "RtlQueryPerformanceCounter"),
    ("ntdll.dll", "RtlQueryPerformanceFrequency"),
    ("ntdll.dll", "RtlWakeAddressSingle"),
    ("ntdll.dll", "RtlWakeAddressAll"),
    ("ntdll.dll", "RtlInitializeSRWLock"),
    ("ntdll.dll", "RtlAcquireSRWLockExclusive"),
    ("ntdll.dll", "RtlAcquireSRWLockShared"),
    ("ntdll.dll", "RtlReleaseSRWLockExclusive"),
    ("ntdll.dll", "RtlReleaseSRWLockShared"),
    ("ntdll.dll", "RtlTryAcquireSRWLockExclusive"),
    ("ntdll.dll", "RtlTryAcquireSRWLockShared"),
    ("ntdll.dll", "RtlSleepConditionVariableSRW"),
    ("ntdll.dll", "NtQueryInformationFile"),
    ("ntdll.dll", "NtQueryVolumeInformationFile"),
    ("ntdll.dll", "NtQueryAttributesFile"),
    ("ntdll.dll", "NtQueryFullAttributesFile"),
    ("ntdll.dll", "NtQueryDirectoryFile"),
    ("ntdll.dll", "NtQueryDirectoryFileEx"),
    ("ntdll.dll", "NtSetInformationFile"),
    ("ntdll.dll", "NtFlushBuffersFile"),
    ("ntdll.dll", "NtFlushBuffersFileEx"),
    ("ntdll.dll", "NtFsControlFile"),
    ("rpcrt4.dll", "UuidCreate"),
    ("powrprof.dll", "CallNtPowerInformation"),
    ("powrprof.dll", "GetPwrCapabilities"),
    ("powrprof.dll", "PowerDeterminePlatformRole"),
    ("powrprof.dll", "PowerDeterminePlatformRoleEx"),
    ("powrprof.dll", "IsPwrHibernateAllowed"),
    ("powrprof.dll", "IsPwrShutdownAllowed"),
    ("powrprof.dll", "IsPwrSuspendAllowed"),
    ("ntdll.dll", "NtPowerInformation"),
    ("kernel32.dll", "SetThreadExecutionState"),
    ("kernel32.dll", "GetSystemPowerStatus"),
    ("kernel32.dll", "GlobalReAlloc"),
    ("kernel32.dll", "GlobalHandle"),
    ("kernel32.dll", "GlobalFlags"),
    ("kernel32.dll", "LocalReAlloc"),
    ("kernel32.dll", "LocalSize"),
    ("kernel32.dll", "LocalLock"),
    ("kernel32.dll", "LocalUnlock"),
    ("kernel32.dll", "GetSystemTimes"),
    ("kernel32.dll", "GetProcessTimes"),
    ("kernel32.dll", "GetProcessIoCounters"),
    ("kernel32.dll", "QueryFullProcessImageNameW"),
    ("kernel32.dll", "QueryFullProcessImageNameA"),
    ("kernel32.dll", "GetThreadTimes"),
    ("kernel32.dll", "GetThreadId"),
    ("kernel32.dll", "OpenThread"),
    ("kernel32.dll", "SetThreadAffinityMask"),
    ("kernel32.dll", "GetProcessAffinityMask"),
    ("kernel32.dll", "GetProcessGroupAffinity"),
    ("kernel32.dll", "GetLogicalProcessorInformation"),
    ("kernel32.dll", "GetLogicalProcessorInformationEx"),
    ("kernel32.dll", "SetProcessAffinityMask"),
    ("kernel32.dll", "GetThreadGroupAffinity"),
    ("kernel32.dll", "SetThreadGroupAffinity"),
    ("kernel32.dll", "GetThreadPriority"),
    ("kernel32.dll", "GetPriorityClass"),
    ("kernel32.dll", "SetPriorityClass"),
    ("kernel32.dll", "SetThreadPriority"),
    ("kernel32.dll", "GetProcessIdOfThread"),
    ("kernel32.dll", "QueryThreadCycleTime"),
    ("kernel32.dll", "QueryProcessCycleTime"),
    ("kernel32.dll", "GetCurrentProcessorNumber"),
    ("kernel32.dll", "GetCurrentProcessorNumberEx"),
    ("kernel32.dll", "IsProcessorFeaturePresent"),
    ("ntdll.dll", "RtlGetCurrentProcessorNumberEx"),
    ("ntdll.dll", "RtlIsProcessorFeaturePresent"),
    ("kernel32.dll", "GetActiveProcessorCount"),
    ("kernel32.dll", "GetMaximumProcessorCount"),
    ("kernel32.dll", "GetActiveProcessorGroupCount"),
    ("kernel32.dll", "GetMaximumProcessorGroupCount"),
    ("kernel32.dll", "GetNumaProcessorNode"),
    ("kernel32.dll", "GetNumaProcessorNodeEx"),
    ("kernel32.dll", "GetNumaNodeProcessorMask"),
    ("kernel32.dll", "GetNumaNodeProcessorMaskEx"),
    ("kernel32.dll", "GetNumaHighestNodeNumber"),
    ("kernel32.dll", "GetNumaAvailableMemoryNode"),
    ("kernel32.dll", "GetNumaAvailableMemoryNodeEx"),
    ("kernel32.dll", "GlobalMemoryStatus"),
    ("kernel32.dll", "GlobalMemoryStatusEx"),
    ("psapi.dll", "GetProcessMemoryInfo"),
    ("kernel32.dll", "K32GetProcessMemoryInfo"),
    ("psapi.dll", "GetPerformanceInfo"),
    ("kernel32.dll", "K32GetPerformanceInfo"),
    ("ntdll.dll", "NtQueryInformationProcess"),
    ("ntdll.dll", "NtQuerySystemInformation"),
    ("ntdll.dll", "NtQuerySystemInformationEx"),
    ("ntdll.dll", "NtSetInformationProcess"),
    ("psapi.dll", "GetProcessImageFileNameA"),
    ("psapi.dll", "GetProcessImageFileNameW"),
    ("kernel32.dll", "K32GetProcessImageFileNameA"),
    ("kernel32.dll", "K32GetProcessImageFileNameW"),
];

fn native_x86_import(gates: &Gates, dll: &str, name: &[u8]) -> Option<u32> {
    let ntdll = dll.eq_ignore_ascii_case("ntdll.dll");
    let kernel32 = dll.eq_ignore_ascii_case("kernel32.dll");
    match name {
        b"RtlCaptureContext" if ntdll || kernel32 => Some(gates.capture_context()),
        b"DebugBreak" if kernel32 => Some(gates.debug_break()),
        b"DbgBreakPoint" | b"DbgUserBreakPoint" if ntdll => Some(gates.debug_break()),
        _ => None,
    }
}

fn import_address(gates: &Gates, index: usize, dll: &str, name: &str) -> u32 {
    native_x86_import(gates, dll, name.as_bytes()).unwrap_or_else(|| gates.import(index))
}

fn shlwapi_stream_export(ordinal: u32) -> Option<&'static str> {
    match ordinal {
        1 => Some("ParseURLA"),
        2 => Some("ParseURLW"),
        3 => Some("PathFileExistsDefExtA"),
        4 => Some("PathFileExistsDefExtW"),
        5 => Some("PathFindOnPathExA"),
        6 => Some("PathFindOnPathExW"),
        12 => Some("SHCreateMemStream"),
        16 => Some("SHCreateThread"),
        169 => Some("IUnknown_AtomicRelease"),
        199 => Some("IUnknown_Set"),
        222 => Some("SHGlobalCounterCreate"),
        223 => Some("SHGlobalCounterGetValue"),
        224 => Some("SHGlobalCounterIncrement"),
        422 => Some("SHGlobalCounterCreateNamedA"),
        423 => Some("SHGlobalCounterCreateNamedW"),
        424 => Some("SHGlobalCounterDecrement"),
        172 => Some("IUnknown_GetWindow"),
        219 => Some("QISearch"),
        175 => Some("IUnknown_GetClassID"),
        174 => Some("IUnknown_SetSite"),
        176 => Some("IUnknown_QueryService"),
        256 => Some("IUnknown_GetSite"),
        280 => Some("SHRegGetIntW"),
        151 => Some("StrCmpNCA"),
        152 => Some("StrCmpNCW"),
        153 => Some("StrCmpNICA"),
        154 => Some("StrCmpNICW"),
        155 => Some("StrCmpCA"),
        156 => Some("StrCmpCW"),
        157 => Some("StrCmpICA"),
        158 => Some("StrCmpICW"),
        162 => Some("SHTruncateString"),
        166 => Some("SHIsEmptyStream"),
        170 => Some("PathSkipLeadingSlashesA"),
        445 => Some("PathFileExistsAndAttributesA"),
        446 => Some("PathFileExistsAndAttributesW"),
        455 => Some("PathIsValidCharA"),
        456 => Some("PathIsValidCharW"),
        345 => Some("SHAnsiToAnsi"),
        346 => Some("SHUnicodeToUnicode"),
        399 => Some("StrCpyNXA"),
        400 => Some("StrCpyNXW"),
        184 => Some("IStream_Read"),
        212 => Some("IStream_Write"),
        213 => Some("IStream_Reset"),
        215 => Some("SHAnsiToUnicode"),
        216 => Some("SHAnsiToUnicodeCP"),
        218 => Some("SHUnicodeToAnsiCP"),
        217 => Some("SHUnicodeToAnsi"),
        214 => Some("IStream_Size"),
        512 => Some("IStream_ReadPidl"),
        513 => Some("IStream_WritePidl"),
        _ => None,
    }
}

fn shcore_ordinal_export(ordinal: u32) -> Option<&'static str> {
    match ordinal {
        170 => Some("PathIsNetworkPathW"),
        171 => Some("PathIsNetworkPathA"),
        172 => Some("PathBuildRootW"),
        173 => Some("PathBuildRootA"),
        175 => Some("IsNetDrive"),
        102 => Some("SHIsEmptyStream"),
        122 => Some("SHRegGetValueFromHKCUHKLM"),
        130 => Some("SHGlobalCounterGetValue"),
        131 => Some("SHGlobalCounterIncrement"),
        132 => Some("SHGlobalCounterDecrement"),
        143 => Some("StrRetToStrW"),
        144 => Some("StrRetToBSTR"),
        145 => Some("StrRetToBufW"),
        151 => Some("SHUnicodeToAnsiCP"),
        150 => Some("SHAnsiToUnicodeCP"),
        142 => Some("IUnknown_GetClassID"),
        _ => None,
    }
}

fn shell32_pidl_export(ordinal: u32) -> Option<&'static str> {
    match ordinal {
        2 => Some("SHChangeNotifyRegister"),
        4 | 641 => Some("SHChangeNotifyDeregister"),
        640 => Some("NTSHChangeNotifyRegister"),
        644 => Some("SHChangeNotification_Lock"),
        645 => Some("SHChangeNotification_Unlock"),
        66 => Some("IsNetDrive"),
        16 => Some("ILFindLastID"),
        17 => Some("ILRemoveLastID"),
        18 => Some("ILClone"),
        19 => Some("ILCloneFirst"),
        25 => Some("ILCombine"),
        153 => Some("ILGetNext"),
        155 => Some("ILFree"),
        21 => Some("ILIsEqual"),
        23 => Some("ILIsParent"),
        24 => Some("ILFindChild"),
        152 => Some("ILGetSize"),
        28 => Some("SHILCreateFromPath"),
        154 => Some("ILAppendID"),
        157 => Some("ILCreateFromPathW"),
        189 => Some("ILCreateFromPathA"),
        190 => Some("ILCreateFromPathW"),
        26 => Some("ILLoadFromStream"),
        27 => Some("ILSaveToStream"),
        _ => None,
    }
}

fn import_name(dll_name: &str, symbol: &Symbol) -> String {
    match symbol {
                Symbol::Name { name, .. } => name.clone(),
        Symbol::Ordinal(2) if dll_name.eq_ignore_ascii_case("cmdext.dll") => "DoSHChangeNotify".into(),
        Symbol::Ordinal(11) if dll_name.eq_ignore_ascii_case("cmdext.dll") => "ShellExecuteWorker".into(),
                Symbol::Ordinal(17) if dll_name.eq_ignore_ascii_case("comctl32.dll") => {
                    "InitCommonControls".into()
                }
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("shell32.dll") => {
                    shell32_pidl_export(u32::from(*ordinal)).map(str::to_owned)
                        .unwrap_or_else(|| format!("#{ordinal}"))
                }
                Symbol::Ordinal(2) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => "SysAllocString".into(),
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("shlwapi.dll") => {
                    shlwapi_stream_export(u32::from(*ordinal)).map(str::to_owned).unwrap_or_else(|| format!("#{ordinal}"))
                }
                Symbol::Ordinal(170) if dll_name.eq_ignore_ascii_case("api-ms-win-shcore-path-l1-1-0.dll") =>
                    "PathIsNetworkPathW".into(),
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("shcore.dll") => {
                    shcore_ordinal_export(u32::from(*ordinal)).map(str::to_owned)
                        .unwrap_or_else(|| format!("#{ordinal}"))
                }
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("oleaut32.dll") => {
                    oleaut32_ordinal_export(*ordinal).map_or_else(|| format!("#{ordinal}"), str::to_owned)
                }
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("cabinet.dll") => {
                    cabinet::EXPORTS.iter().find(|(id, _)| *id == u32::from(*ordinal))
                        .map_or_else(|| format!("#{ordinal}"), |(_, name)| (*name).into())
                }
                Symbol::Ordinal(ordinal) if dll_name.eq_ignore_ascii_case("msi.dll") => {
                    msi::ordinal(*ordinal).map_or_else(|| format!("#{ordinal}"), str::to_owned)
                }
                Symbol::Ordinal(ordinal) => format!("#{ordinal}"),
            }
}

fn oleaut32_ordinal_export(ordinal: u16) -> Option<&'static str> {
    Some(match ordinal {
        2 => "SysAllocString",
        3 => "SysReAllocString",
        4 => "SysAllocStringLen",
        5 => "SysReAllocStringLen",
        6 => "SysFreeString",
        7 => "SysStringLen",
        8 => "VariantInit",
        9 => "VariantClear",
        10 => "VariantCopy",
        11 => "VariantCopyInd",
        12 => "VariantChangeType",
        13 => "VariantTimeToDosDateTime",
        14 => "DosDateTimeToVariantTime",
        15 => "SafeArrayCreate",
        16 => "SafeArrayDestroy",
        17 => "SafeArrayGetDim",
        18 => "SafeArrayGetElemsize",
        19 => "SafeArrayGetUBound",
        20 => "SafeArrayGetLBound",
        21 => "SafeArrayLock",
        22 => "SafeArrayUnlock",
        23 => "SafeArrayAccessData",
        24 => "SafeArrayUnaccessData",
        25 => "SafeArrayGetElement",
        26 => "SafeArrayPutElement",
        27 => "SafeArrayCopy",
        28 => "DispGetParam",
        29 => "DispGetIDsOfNames",
        30 => "DispInvoke",
        36 => "SafeArrayAllocDescriptor",
        37 => "SafeArrayAllocData",
        38 => "SafeArrayDestroyDescriptor",
        39 => "SafeArrayDestroyData",
        40 => "SafeArrayRedim",
        41 => "SafeArrayAllocDescriptorEx",
        42 => "SafeArrayCreateEx",
        43 => "SafeArrayCreateVectorEx",
        52 => "VarI2FromCy",
        53 => "VarI2FromDate",
        61 => "VarI4FromR8",
        62 => "VarI4FromCy",
        63 => "VarI4FromDate",
        66 => "VarI4FromBool",
        72 => "VarR4FromCy",
        73 => "VarR4FromDate",
        77 => "SafeArrayGetVartype",
        80 => "VarR8FromI4",
        82 => "VarR8FromCy",
        83 => "VarR8FromDate",
        86 => "VarR8FromBool",
        88 => "VarDateFromUI1",
        89 => "VarDateFromI2",
        90 => "VarDateFromI4",
        91 => "VarDateFromR4",
        92 => "VarDateFromR8",
        93 => "VarDateFromCy",
        96 => "VarDateFromBool",
        98 => "VarCyFromUI1",
        99 => "VarCyFromI2",
        100 => "VarCyFromI4",
        101 => "VarCyFromR4",
        102 => "VarCyFromR8",
        103 => "VarCyFromDate",
        104 => "VarCyFromStr",
        106 => "VarCyFromBool",
        113 => "VarBstrFromCy",
        120 => "VarBoolFromI4",
        122 => "VarBoolFromR8",
        123 => "VarBoolFromDate",
        124 => "VarBoolFromCy",
        134 => "VarUI1FromCy",
        135 => "VarUI1FromDate",
        147 => "VariantChangeTypeEx",
        148 => "SafeArrayPtrOfIndex",
        149 => "SysStringByteLen",
        150 => "SysAllocStringByteLen",
        184 => "SystemTimeToVariantTime",
        185 => "VariantTimeToSystemTime",
        200 => "GetErrorInfo",
        201 => "SetErrorInfo",
        221 => "VarDateFromI1",
        222 => "VarDateFromUI2",
        223 => "VarDateFromUI4",
        225 => "VarCyFromI1",
        226 => "VarCyFromUI2",
        227 => "VarCyFromUI4",
        249 => "VarI1FromDate",
        250 => "VarI1FromCy",
        262 => "VarUI2FromDate",
        263 => "VarUI2FromCy",
        275 => "VarUI4FromDate",
        276 => "VarUI4FromCy",
        299 => "VarCyAdd",
        303 => "VarCyMul",
        304 => "VarCyMulI4",
        305 => "VarCySub",
        306 => "VarCyAbs",
        307 => "VarCyFix",
        308 => "VarCyInt",
        309 => "VarCyNeg",
        310 => "VarCyRound",
        311 => "VarCyCmp",
        312 => "VarCyCmpR8",
        313 => "VarBstrCat",
        314 => "VarBstrCmp",
        319 => "VarDateFromUdateEx",
        329 => "VarCyMulI8",
        330 => "VarDateFromUdate",
        331 => "VarUdateFromDate",
        337 => "VarI8FromCy",
        338 => "VarI8FromDate",
        364 => "VarDateFromI8",
        365 => "VarDateFromUI8",
        366 => "VarCyFromI8",
        367 => "VarCyFromUI8",
        411 => "SafeArrayCreateVector",
        412 => "SafeArrayCopyData",
        413 => "VectorFromBstr",
        414 => "BstrFromVector",
        433 => "VarUI8FromCy",
        434 => "VarUI8FromDate",
        _ => return None,
    })
}

fn module_token(name: &str) -> u32 {
    let lower = name.to_ascii_lowercase();
    let file = lower.rsplit(['\\', '/']).next().unwrap_or_default();
    let file = if file.starts_with("api-ms-win-crt-") {
        "ucrtbase.dll"
    } else if file == "ext-ms-win-ntuser-sysparams-ext-l1-1-1.dll"
        || file == "ext-ms-win-ntuser-sysparams-ext-l1-1-1"
    {
        "user32.dll"
    } else if file.starts_with("api-ms-win-core-path-") {
        "pathcch.dll"
    } else if file.starts_with("api-ms-win-core-errorhandling-") {
        "kernel32.dll"
    } else if file.starts_with("api-ms-win-core-winrt-error-") || file.starts_with("api-ms-win-core-winrt-string-")
        || file.starts_with("api-ms-win-core-winrt-l")
    {
        "combase.dll"
    } else {
        file
    };
    MODULES
        .iter()
        .position(|dll| file == *dll || dll.strip_suffix(".dll") == Some(file))
        .map_or(0, |i| MODULE_TOKEN + i as u32)
}

const STACK_SIZE: usize = 2 * 1024 * 1024;

pub fn run(image: &Image<'_>, guest_path: String, args: &[String]) -> i32 {
    match execute(image, guest_path, args) {
        Ok(code) => code as i32,
        Err(error) => {
            eprintln!("error: x86 guest: {error}");
            3
        }
    }
}

fn execute(image: &Image<'_>, guest_path: String, args: &[String]) -> io::Result<u32> {
    std::fs::create_dir_all(f::installer_destination(r"C:\Windows\Temp")?)?;
    let mut memory = ExecutableMapping::allocate_x86(
        image.optional.size_of_image as usize,
        u32::try_from(image.optional.image_base).map_err(io::Error::other)?,
    )?;
    let base = memory.base() as u32;
    if u64::from(base) != image.optional.image_base && image.relocations().is_empty() {
        return Err(io::Error::other(
            "preferred address unavailable and image has no relocations",
        ));
    }
    let mapped = MappedImage::rebased(image, u64::from(base)).map_err(io::Error::other)?;
    let mut table = Vec::new();
    let gates = Gates::new(
        image.imported_symbol_count()
            + image.delay_imported_symbol_count()
            + DYNAMIC.len()
            + crt::EXPORTS.len()
            + cabinet::EXPORTS.len()
            + dll::EXTRA_GATES
            + shell_link::METHODS.len()
            + msxml::args().count()
            + lock_bytes::ARGS.len() + lock_bytes::STREAM_ARGS.len() + shell_folder::ARGS.len() + shell_folder::ENUM_ARGS.len() + shell_data::ARGS.len() + shell_folder::INFO_ARGS.len() + shell_item::ARGS.len() + shell_item::STORE_ARGS.len() + shell_item::LIST_ARGS.len() + shell_item::DESCRIPTION_ARGS.len() + shell_item::ENUM_TYPE_ARGS.len() + shell_item::SYSTEM_ARGS.len() + shell_item::FACTORY_ARGS.len() + shell_item::CAPABILITY_ARGS.len() + shell_item::NAMED_ARGS.len() + shell_item::BAG_ARGS.len() + shell_item::ENUM_ARGS.len() + shell_item::ARRAY_ARGS.len() + error_info::ARGS.len() + threading_info::ARGS.len() + site::THREAD_REF_ARGS.len() + task_allocator::ARGS.len(),
    )?;
    unsafe {
        ptr::copy_nonoverlapping(mapped.bytes().as_ptr(), memory.as_mut_ptr(), mapped.size())
    };
    let imports = image
        .imports()
        .iter()
        .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports))
        .chain(
            image
                .delay_imports()
                .iter()
                .map(|lib| (&lib.dll_name, lib.iat_rva, &lib.imports)),
        );
    for (dll_name, iat_rva, symbols) in imports {
        for (position, symbol) in symbols.iter().enumerate() {
            let name = import_name(dll_name, symbol);
            let offset = iat_rva as usize + position * 4;
            if offset.checked_add(4).is_none_or(|end| end > mapped.size()) {
                return Err(io::Error::other("import address is outside the PE32 image"));
            }
            unsafe {
                memory
                    .as_mut_ptr()
                    .add(offset)
                    .cast::<u32>()
                    .write_unaligned(import_address(&gates, table.len(), dll_name, &name))
            };
            table.push(Import {
                dll: dll_name.clone(),
                name,
            });
        }
    }
    let tls = unsafe { k::StaticTls::prepare(image, &mapped, base as usize, 0) }
        .map_err(io::Error::other)?;
    let dynamic_offset = table.len();
    table.extend(DYNAMIC.iter().map(|&(dll, name)| Import {
        dll: dll.into(),
        name: name.into(),
    }));
    table.extend(crt::EXPORTS.iter().map(|&name| Import {
        dll: "ucrtbase.dll".into(),
        name: name.into(),
    }));
    let cabinet_offset = table.len();
    table.extend(cabinet::EXPORTS.iter().map(|&(_, name)| Import {
        dll: "cabinet.dll".into(),
        name: name.into(),
    }));
    let com_offset = table.len();
    table.extend(shell_link::METHODS.iter().map(|&(name, _)| Import {
        dll: "ShellLink".into(),
        name: name.into(),
    }));
    let xml_offset = table.len();
    let xml_args: Vec<_> = msxml::args().collect();
    table.extend(xml_args.iter().enumerate().map(|(slot, _)| Import {
        dll: "MSXML".into(),
        name: format!("vtable slot {slot}"),
    }));
    let lock_bytes_offset = table.len();
    table.extend(lock_bytes::ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "ILockBytes".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(lock_bytes::STREAM_ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IStream".into(),
        name: format!("vtable slot {slot}"),
    }));
    let shell_folder_offset = table.len();
    table.extend(shell_folder::ARGS.iter().chain(&shell_folder::ENUM_ARGS).chain(&shell_data::ARGS).enumerate().map(|(slot, _)| Import {
        dll: "IShellFolder".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(shell_folder::INFO_ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IQueryInfo".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(shell_item::ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IShellItem2".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(shell_item::STORE_ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IPropertyStore".into(),
        name: format!("vtable slot {slot}"),
    }));
    for (name, args) in [
        ("IPropertyDescriptionList", shell_item::LIST_ARGS.as_slice()),
        ("IPropertyDescription", shell_item::DESCRIPTION_ARGS.as_slice()),
        ("IPropertyEnumTypeList", shell_item::ENUM_TYPE_ARGS.as_slice()),
        ("IPropertySystem", shell_item::SYSTEM_ARGS.as_slice()),
        ("IClassFactory", shell_item::FACTORY_ARGS.as_slice()),
        ("IPropertyStoreCapabilities", shell_item::CAPABILITY_ARGS.as_slice()),
        ("INamedPropertyStore", shell_item::NAMED_ARGS.as_slice()),
        ("IPropertyBag", shell_item::BAG_ARGS.as_slice()),
        ("IEnumShellItems", shell_item::ENUM_ARGS.as_slice()),
        ("IShellItemArray", shell_item::ARRAY_ARGS.as_slice()),
    ] {
        table.extend(args.iter().enumerate().map(|(slot, _)| Import {
            dll: name.into(),
            name: format!("vtable slot {slot}"),
        }));
    }
    table.extend(error_info::ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IRestrictedErrorInfo".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(threading_info::ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IComThreadingInfo".into(),
        name: format!("vtable slot {slot}"),
    }));
    table.extend(site::THREAD_REF_ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IUnknown".into(),
        name: format!("thread reference vtable slot {slot}"),
    }));
    table.extend(task_allocator::ARGS.iter().enumerate().map(|(slot, _)| Import {
        dll: "IMalloc".into(),
        name: format!("vtable slot {slot}"),
    }));
    let stack = ExecutableMapping::allocate_x86(STACK_SIZE, 0)?;
    let start = stack.base() as u32;
    let end = start + STACK_SIZE as u32;
    let entry = image.optional.entry_rva;
    if entry == 0 || entry as usize >= mapped.size() {
        return Err(io::Error::other("entry point is outside the PE32 image"));
    }
    mead_rt::set_guest_args(
        std::iter::once(guest_path)
            .chain(args.iter().cloned())
            .collect(),
    );
    mead_rt::set_guest_image_base(base.into());
    mead_rt::set_guest_image_size(mapped.size() as u64);
    mead_host::linux::install_crash_reporter();
    mead_host::linux::set_crash_guest_image(base.into(), mapped.size() as u64);
    let (command_line, command_line_addresses) = low_command_line()?;
    let mut registers = Registers::default();
    registers.ip = base + entry;
    registers.sp = end - 128;
    unsafe { (registers.sp as *mut u32).write(gates.exit()) };
    mead_rt::log!(format_args!(
        "entering PE32 guest at 0x{:08X} with x86 ABI",
        registers.ip
    ));

    let runtime = Arc::new(Runtime {
        _image: Mutex::new(memory),
        _command_line: Mutex::new(command_line),
        gates,
        tls,
        table,
        base,
        command_line: command_line_addresses,
        main_thread: k::GetCurrentThreadId(),
        dynamic_offset,
        com_offset,
        cabinet_offset,
        cabinets: Default::default(),
        dlls: Default::default(),
        xml_offset,
        xml_args,
        lock_bytes_offset,
        lock_bytes: Default::default(),
        shell_folder_offset,
        shell_folders: Default::default(),
        shell_enumerators: Default::default(),
        shell_data: Default::default(),
        shell_folder_info: Default::default(),
        shell_items: Default::default(),
        shell_item_enums: Default::default(),
        shell_item_arrays: Default::default(),
        shell_stores: Default::default(),
        xml_objects: Default::default(),
        xml_server_locks: Default::default(),
        shell_links: Default::default(),
        builtin_class_factories: Default::default(),
        allocations: Default::default(),
        hstring_buffers: Default::default(),
        error_contexts: Default::default(),
        threading_contexts: Default::default(),
        crt: Default::default(),
        suspended: Default::default(),
        folders: Default::default(),
        error: Default::default(),
        trace: mead_rt::trace_enabled("MEAD_TRACE_X86"),
    });
    unsafe {
        mead_winapi::user32::with_x86_window_callback(
            (&runtime as *const Arc<Runtime>) as usize,
            window_callback,
            general_user_callback,
            || runtime.run_thread(&mut registers, start, end, 1, 0),
        )
    }
}

struct Runtime {
    _image: Mutex<ExecutableMapping>,
    _command_line: Mutex<ExecutableMapping>,
    gates: Gates,
    tls: Option<k::StaticTls>,
    table: Vec<Import>,
    base: u32,
    command_line: [u32; 2],
    main_thread: u32,
    dynamic_offset: usize,
    com_offset: usize,
    cabinet_offset: usize,
    cabinets: Mutex<HashMap<u32, cabinet::Fdi>>,
    dlls: Mutex<dll::Modules>,
    xml_offset: usize,
    xml_args: Vec<u32>,
    lock_bytes_offset: usize,
    lock_bytes: Mutex<lock_bytes::Objects>,
    shell_folder_offset: usize,
    shell_folders: Mutex<shell_folder::Objects>,
    shell_enumerators: Mutex<shell_folder::Enumerators>,
    shell_data: Mutex<shell_data::Objects>,
    shell_folder_info: Mutex<shell_folder::InfoObjects>,
    shell_items: Mutex<shell_item::Objects>,
    shell_item_enums: Mutex<shell_item::Enumerators>,
    shell_item_arrays: Mutex<shell_item::Arrays>,
    shell_stores: Mutex<shell_item::Stores>,
    xml_objects: Mutex<HashMap<u32, msxml::Object>>,
    xml_server_locks: Mutex<u32>,
    shell_links: Mutex<shell_link::Links>,
    builtin_class_factories: Mutex<shell_link::Factories>,
    hstring_buffers: Mutex<HashMap<u32, u32>>,
    error_contexts: Mutex<HashMap<u32, Vec<u32>>>,
    threading_contexts: Mutex<HashMap<u32, u32>>,
    allocations: Mutex<Allocations>,
    crt: Mutex<crt::State>,
    suspended: Mutex<HashMap<u32, Arc<ThreadStart>>>,
    folders: Mutex<HashMap<u32, (ExecutableMapping, Vec<u16>)>>,
    error: Mutex<Option<io::Error>>,
    trace: bool,
}

unsafe fn general_user_callback(context: usize, address: u32, args: &[u32]) {
    let runtime = unsafe { &*(context as *const Arc<Runtime>) };
    if let Err(error) = runtime.call_guest(address, args) {
        runtime.report_error(error);
    }
}

unsafe fn window_callback(context: usize, address: u32, arguments: [usize; 4]) -> usize {
    let runtime = unsafe { &*(context as *const Arc<Runtime>) };
    let result = (|| {
        let mut stack = ExecutableMapping::allocate_x86(128 * 1024, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        let mut parameter = arguments[3] as u32;
        let scratch = stack.as_mut_ptr();
        let mut copy_back = 0;
        if arguments[3] > u32::MAX as usize {
            let source = arguments[3] as *const u8;
            match arguments[1] {
                0x4e => parameter = unsafe { notify32(arguments[3], scratch.cast()) },
                0x01 | 0x81 => {
                    let pointer = |offset| unsafe {
                        source.add(offset).cast::<usize>().read_unaligned() as u32
                    };
                    let word =
                        |offset| unsafe { source.add(offset).cast::<u32>().read_unaligned() };
                    let fields = [
                        pointer(0),
                        pointer(8),
                        pointer(16),
                        pointer(24),
                        word(32),
                        word(36),
                        word(40),
                        word(44),
                        word(48),
                        pointer(56),
                        pointer(64),
                        word(72),
                    ];
                    unsafe { scratch.cast::<[u32; 12]>().write_unaligned(fields) };
                    parameter = start;
                }
                0x83 if arguments[2] == 0 => {
                    copy_back = 16;
                    unsafe { ptr::copy_nonoverlapping(source, scratch, copy_back) };
                    parameter = start;
                }
                _ => {}
            }
        }
        let words = [
            runtime.gates.exit(),
            arguments[0] as u32,
            arguments[1] as u32,
            arguments[2] as u32,
            parameter,
        ];
        unsafe { (registers.sp as *mut [u32; 5]).write(words) };
        let result = runtime.drive(&mut registers, start, end);
        if copy_back != 0 {
            unsafe { ptr::copy_nonoverlapping(scratch, arguments[3] as *mut u8, copy_back) };
        }
        result
    })();
    match result {
        Ok(value) => value as i32 as isize as usize,
        Err(error) => {
            runtime.report_error(error);
            0
        }
    }
}

#[derive(Default)]
struct ThreadStart {
    runnable: Mutex<bool>,
    changed: Condvar,
}

struct Worker {
    runtime: Arc<Runtime>,
    address: u32,
    parameter: u32,
    stack_size: usize,
    start: Option<Arc<ThreadStart>>,
}

unsafe extern "win64" fn worker_start(argument: usize) -> u32 {
    let Worker {
        runtime,
        address,
        parameter,
        stack_size,
        start,
    } = *unsafe { Box::from_raw(argument as *mut Worker) };
    if let Some(start) = start {
        let ready = start.runnable.lock().unwrap();
        drop(start.changed.wait_while(ready, |ready| !*ready).unwrap());
    }
    let result = runtime.run_worker(address, &[parameter], stack_size);
    match result {
        Ok(code) => code,
        Err(error) => {
            runtime.report_error(error);
            3
        }
    }
}

thread_local! {
    static TEB32_SELECTOR: Cell<u32> = const { Cell::new(0) };
    static TEB32_PEB: Cell<u32> = const { Cell::new(0) };
}

impl Runtime {
    fn run_crt_initializers(self: &Arc<Self>, first: u32, last: u32, stop_on_error: bool) -> io::Result<u32> {
        if first == 0 || last <= first {
            return Ok(0);
        }
        if (last - first) % 4 != 0 {
            return Err(io::Error::other("invalid x86 CRT initializer table bounds"));
        }
        for slot in (first..last).step_by(4) {
            let initializer = unsafe { (slot as *const u32).read_unaligned() };
            if initializer != 0 {
                let result = self.call_guest(initializer, &[])?;
                if stop_on_error && result != 0 {
                    return Ok(result);
                }
            }
        }
        Ok(0)
    }

    fn execute_once(self: &Arc<Self>, once: u32, callback: u32, parameter: u32, output: u32) -> io::Result<Result<(), u32>> {
        use mead_winapi::sync;
        if callback == 0 {
            return Ok(Err(87));
        }
        let cell = once as *mut u8;
        let value = match unsafe { sync::begin_init_once(cell, 0, true) } {
            Ok(Some(value)) => value as u32,
            Err(error) => return Ok(Err(error)),
            Ok(None) => {
                let result = (|| {
                    let mut context = ExecutableMapping::allocate_x86(4, 0)?;
                    let address = context.base() as u32;
                    if self.call_guest(callback, &[once, parameter, address])? == 0 {
                        return Ok(Err(31));
                    }
                    let value = unsafe { context.as_mut_ptr().cast::<u32>().read() };
                    Ok(unsafe { sync::complete_init_once(cell, 0, value as usize, true) }.map(|()| value))
                })();
                match result {
                    Ok(Ok(value)) => value,
                    error => {
                        unsafe { sync::complete_init_once(cell, 4, 0, true) }.ok();
                        return error.map(|result| result.map(|_| ()));
                    }
                }
            }
        };
        if output != 0 {
            unsafe { (output as *mut u32).write_unaligned(value) };
        }
        Ok(Ok(()))
    }

    fn run_worker(self: &Arc<Self>, address: u32, args: &[u32], stack_size: usize) -> io::Result<u32> {
        let stack = ExecutableMapping::allocate_x86(stack_size, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        unsafe {
            let words = registers.sp as *mut u32;
            words.write(self.gates.exit());
            ptr::copy_nonoverlapping(args.as_ptr(), words.add(1), args.len());
            mead_winapi::user32::with_x86_window_callback(
                (self as *const Arc<Runtime>) as usize,
                window_callback,
                general_user_callback,
                || self.run_thread(&mut registers, start, end, 2, 3),
            )
        }
    }

    fn enum_resources(self: &Arc<Self>, api: &str, args: &[u32]) -> io::Result<(u32, u32)> {
        use mead_winapi::resources;
        let ansi = api.ends_with('A');
        let module = args[0];
        let callback_module = if module == 0 { mead_rt::guest_image_base() as u32 } else { module };
        let count = if api.starts_with("EnumResourceTypes") {
            3
        } else if api.starts_with("EnumResourceNames") {
            4
        } else {
            5
        };
        let callback = args[count - 2];
        let param = args[count - 1];
        if callback == 0 {
            mead_rt::set_guest_last_error(87);
            return Ok((count as u32, 0));
        }
        let visit = |value| {
            let callback_args = [callback_module, args[1], args[2], value, param];
            match count {
                3 => self.call_guest(callback, &[callback_module, value, param]),
                4 => self.call_guest(callback, &[callback_module, args[1], value, param]),
                _ => self.call_guest(callback, &callback_args),
            }
        };
        let names = unsafe {
            match count {
                3 => resources::resource_types(module as usize),
                4 if ansi => resources::with_ansi_resource_name(args[1] as *const u8, |kind| {
                    resources::resource_names(module as usize, kind)
                }),
                4 => resources::resource_names(module as usize, args[1] as *const u16),
                _ => {
                    let languages = if ansi {
                        resources::with_ansi_resource_name(args[1] as *const u8, |kind| {
                            resources::with_ansi_resource_name(args[2] as *const u8, |name| {
                                resources::resource_languages(module as usize, kind, name)
                            })
                        })
                    } else {
                        resources::resource_languages(module as usize, args[1] as *const u16, args[2] as *const u16)
                    };
                    languages.map(|languages| languages.into_iter().map(|id| mead_pe::ResourceName::Id(u32::from(id))).collect())
                }
            }
        };
        let names = match names {
            Ok(names) => names,
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                return Ok((count as u32, 0));
            }
        };
        for name in names {
            let result = match name {
                mead_pe::ResourceName::Id(id) => visit(id)?,
                mead_pe::ResourceName::Name(name) => {
                    let bytes: Vec<u8> = if ansi {
                        name.chars().map(|ch| u8::try_from(ch).unwrap_or(b'?')).chain([0]).collect()
                    } else {
                        name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
                    };
                    let Ok(mut mapping) = ExecutableMapping::allocate_x86(bytes.len(), 0) else {
                        mead_rt::set_guest_last_error(8);
                        return Ok((count as u32, 0));
                    };
                    unsafe { mapping.as_mut_ptr().copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
                    visit(mapping.base() as u32)?
                }
            };
            if result == 0 {
                mead_rt::set_guest_last_error(15106);
                return Ok((count as u32, 0));
            }
        }
        Ok((count as u32, 1))
    }

    fn dispatch_apcs(self: &Arc<Self>, milliseconds: u32) -> io::Result<bool> {
        use mead_winapi::kernel32::linux_apc::take_apc;
        self.dispatch_pending_apcs(take_apc(milliseconds))
    }

    fn dispatch_pending_apcs(self: &Arc<Self>, first: Option<k::linux_apc::Apc>) -> io::Result<bool> {
        use mead_winapi::kernel32::linux_apc::take_apc;
        let Some(mut apc) = first else { return Ok(false) };
        loop {
            self.call_guest(apc.callback as u32, &[apc.data as u32])?;
            let Some(next) = take_apc(0) else { return Ok(true) };
            apc = next;
        }
    }

    fn dispatch_raised_exception(
        self: &Arc<Self>, registers: &mut Registers, words: &[u32; 17],
    ) -> io::Result<bool> {
        let handlers = k::vectored_exception_handlers();
        if handlers.is_empty() {
            return Ok(false);
        }
        let mut frame = ExecutableMapping::allocate_x86(0x340, 0)?;
        let pointers = frame.base() as u32;
        let record = pointers + 8;
        let context = pointers + 0x60;
        let mut exception = [0u32; 20];
        let flags = words[2] & 1;
        let count = if words[4] == 0 { 0 } else { words[3].min(15) };
        exception[..5].copy_from_slice(&[words[1] & !0x1000_0000, flags, 0, words[0], count]);
        if count != 0 {
            for index in 0..count as usize {
                exception[5 + index] = unsafe { (words[4] as *const u32).add(index).read_unaligned() };
            }
        }
        let state = registers.exception_context(words[0], registers.sp + 20);
        unsafe {
            (frame.as_mut_ptr() as *mut [u32; 2]).write([record, context]);
            (record as *mut [u32; 20]).write(exception);
            (context as *mut [u32; 179]).write(state);
        }
        for handler in handlers {
            let Ok(handler) = u32::try_from(handler) else { continue };
            if self.call_guest(handler, &[pointers])? == u32::MAX {
                if flags == 0 {
                    for continuation in k::vectored_continue_handlers() {
                        let Ok(continuation) = u32::try_from(continuation) else { continue };
                        if self.call_guest(continuation, &[pointers])? == u32::MAX {
                            break;
                        }
                    }
                    let state = unsafe { (context as *const [u32; 179]).read() };
                    registers.restore_exception_context(&state);
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        Ok(false)
    }

    fn unwind_x86(
        self: &Arc<Self>, registers: &mut Registers, words: &[u32; 17], stack: std::ops::Range<u32>,
    ) -> io::Result<()> {
        let teb = TEB32_PEB.get().checked_sub(0x1100).ok_or_else(|| io::Error::other("missing x86 TEB"))?;
        let chain = teb as *mut u32;
        let original_stack = unsafe { chain.add(2).read()..chain.add(1).read() };
        let target = words[1];
        let mut frame = unsafe { chain.read() };
        let scratch = ExecutableMapping::allocate_x86(0x380, 0)?;
        let base = scratch.base() as u32;
        let record = if words[3] != 0 { words[3] } else { base };
        let context = base + 0x60;
        let dispatch = base + 0x340;
        let mut state = registers.exception_context(words[0], registers.sp + 20);
        state[44] = words[4]; // Eax in the PE32 CONTEXT.
        unsafe {
            if words[3] == 0 {
                (record as *mut [u32; 5]).write([0xc000_0027, 0, 0, words[0], 0]);
            }
            let flags = (record as *mut u32).add(1);
            flags.write_unaligned(flags.read_unaligned() | if target == 0 { 6 } else { 2 });
            (context as *mut [u32; 179]).write(state);
        }
        let valid = |frame: u32| frame % 4 == 0 && [&stack, &original_stack].into_iter().any(|bounds| {
            frame >= bounds.start && frame.checked_add(8).is_some_and(|end| end <= bounds.end)
        });
        let mut seen = std::collections::HashSet::new();
        while frame != u32::MAX && frame != target {
            if !valid(frame) || !seen.insert(frame) {
                return Err(io::Error::other("invalid x86 exception registration during unwind"));
            }
            let registration = unsafe { (frame as *const [u32; 2]).read() };
            unsafe { (dispatch as *mut u32).write(0) };
            match self.call_guest(registration[1], &[record, frame, context, dispatch])? {
                1 => {},
                3 => {
                    frame = unsafe { (dispatch as *const u32).read() };
                    if !valid(frame) {
                        return Err(io::Error::other("invalid x86 collided unwind frame"));
                    }
                }
                _ => return Err(io::Error::other("invalid x86 unwind handler disposition")),
            }
            frame = unsafe { (frame as *const u32).read() };
            unsafe { chain.write(frame) };
        }
        if target != 0 && frame != target {
            return Err(io::Error::other("x86 unwind target is outside the exception chain"));
        }
        let state = unsafe { (context as *const [u32; 179]).read() };
        registers.restore_exception_context(&state);
        Ok(())
    }

    fn register_etw_provider(self: &Arc<Self>, args: &[u32]) -> u32 {
        use mead_winapi::advapi32 as api;
        let [id, callback, context, output] = args[..4].try_into().unwrap();
        let source = if id != 0 && output != 0 && callback != 0 && api::local_etw_trace_enabled() {
            let source = low_allocate(&self.allocations, 16);
            if source == 0 {
                unsafe { (output as *mut u64).write_unaligned(0) };
                return 8; // ERROR_NOT_ENOUGH_MEMORY
            }
            source
        } else {
            0
        };
        let module = (callback != 0).then(|| dll::path_from_address(self, callback)).flatten();
        let status = unsafe { api::register_etw_provider(id as *const u8, output as *mut u64, module) };
        if source == 0 {
            return status;
        }
        let notification = if status == 0 {
            self.call_guest(callback, &[source, 1, 0, 0, 0, 0, 0, 0, context]).map(|_| ())
        } else {
            Ok(())
        };
        self.allocations.lock().unwrap().remove(&source);
        if notification.is_err() {
            let handle = unsafe { (output as *const u64).read_unaligned() };
            api::EventUnregister(handle);
            unsafe { (output as *mut u64).write_unaligned(0) };
            return 31; // ERROR_GEN_FAILURE
        }
        status
    }

    fn enum_code_pages(self: &Arc<Self>, callback: u32, flags: u32, wide: bool) -> io::Result<u32> {
        if callback == 0 {
            mead_rt::set_guest_last_error(87);
            return Ok(0);
        }
        let Some(pages) = k::enum_code_page_ids(flags) else { return Ok(0); };
        self.enum_nls_names(callback, pages.map(|page| page.to_string()), wide, &[])
    }

    fn enum_nls_names(
        self: &Arc<Self>, callback: u32, labels: impl IntoIterator<Item = String>,
        wide: bool, extra: &[u32],
    ) -> io::Result<u32> {
        let labels: Vec<_> = labels.into_iter().collect();
        let Some(length) = labels.iter().map(String::len).max() else { return Ok(1); };
        let scratch = low_allocate(&self.allocations, (length + 1) * 2);
        if scratch == 0 {
            mead_rt::set_guest_last_error(8);
            return Ok(0);
        }
        let result = (|| {
            for text in labels {
                if wide {
                    for (index, unit) in text.encode_utf16().chain([0]).enumerate() {
                        unsafe { (scratch as *mut u16).add(index).write_unaligned(unit) };
                    }
                } else {
                    for (index, byte) in text.bytes().chain([0]).enumerate() {
                        unsafe { (scratch as *mut u8).add(index).write(byte) };
                    }
                }
                if self.call_guest(callback, &[&[scratch], extra].concat())? == 0 {
                    break;
                }
            }
            Ok(1)
        })();
        self.allocations.lock().unwrap().remove(&scratch);
        result
    }

    unsafe fn dispatch_get_param(self: &Arc<Self>, a: &[u32]) -> io::Result<u32> {
        const INVALID: u32 = 0x8007_0057;
        if a[0] == 0 {
            return Ok(INVALID);
        }
        let [values, names, count, named_count] = unsafe { (a[0] as *const [u32; 4]).read_unaligned() };
        if u64::from(names) + u64::from(named_count) * 4 > (1u64 << 32) {
            return Ok(INVALID);
        }
        let index = match unsafe { mead_winapi::ole::dispatch_parameter_index(a[1], count, names as *const i32, named_count) } {
            Ok(index) => index,
            Err(error) => return Ok(error as u32),
        };
        let source = index.checked_mul(16).and_then(|offset| values.checked_add(offset));
        let status = match source {
            Some(source) if values != 0 && source <= u32::MAX - 15 => {
                unsafe { self.change_variant_type(a[3], source, 0, a[2] as u16) }?
            }
            _ => INVALID,
        };
        if (status as i32) < 0 && a[4] != 0 {
            unsafe { (a[4] as *mut u32).write_unaligned(index) };
        }
        Ok(status)
    }

    unsafe fn change_variant_type(self: &Arc<Self>, dest: u32, source: u32, flags: u16, target: u16) -> io::Result<u32> {
        if dest == 0 || source == 0 {
            return Ok(0x8007_0057);
        }
        let input = match unsafe { mead_winapi::ole::indirect_automation_variant(source as *const u8, 4) } {
            Ok(input) => input,
            Err(error) => return Ok(error as u32),
        };
        let kind = u16::from_le_bytes([input[0], input[1]]);
        if kind == target {
            return unsafe { self.copy_indirect_variant(dest, source) };
        }
        let data = if kind == 8 {
            u64::from(u32::from_le_bytes(input[8..12].try_into().unwrap()))
        } else {
            u64::from_le_bytes(input[8..16].try_into().unwrap())
        };
        let value = if target == 8 {
            let text = match mead_winapi::ole::scalar_variant_text(kind, data, flags) {
                Ok(text) => text,
                Err(error) => return Ok(error as u32),
            };
            let units: Vec<_> = text.encode_utf16().collect();
            let string = unsafe { allocate_bstr(&self.allocations, 0, units.len() as u32) };
            if string == 0 {
                return Ok(0x8007_000e);
            }
            unsafe { ptr::copy_nonoverlapping(units.as_ptr(), string as *mut u16, units.len()) };
            u64::from(string)
        } else {
            match unsafe { mead_winapi::ole::coerce_variant_to_scalar(kind, data, target) } {
                Ok(value) => value,
                Err(error) => return Ok(error as u32),
            }
        };
        let status = unsafe {
            automation_variant_with_callbacks(&self.allocations, dest, None,
                |method, object| self.call_guest(method, &[object]).map(|_| ()))
        };
        if matches!(status, Ok(0)) {
            unsafe { (dest as *mut [u32; 4]).write_unaligned([u32::from(target), 0, value as u32, (value >> 32) as u32]) };
        } else if target == 8 {
            free_bstr(&self.allocations, value as u32);
        }
        status
    }

    unsafe fn copy_indirect_variant(self: &Arc<Self>, destination: u32, source: u32) -> io::Result<u32> {
        let mut scratch = 0;
        let mut source = source;
        if source != 0 && destination != 0
            && unsafe { (source as *const u16).read_unaligned() } & 0x4000 != 0
        {
            let bytes = match unsafe { mead_winapi::ole::indirect_automation_variant(source as *const u8, 4) } {
                Ok(bytes) => bytes,
                Err(error) => return Ok(error as u32),
            };
            scratch = low_allocate(&self.allocations, 16);
            if scratch == 0 {
                return Ok(0x8007_000e);
            }
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), scratch as *mut u8, 16) };
            source = scratch;
        }
        let result = unsafe {
            automation_variant_with_callbacks(&self.allocations, destination, Some(source),
                |method, object| self.call_guest(method, &[object]).map(|_| ()))
        };
        if scratch != 0 {
            self.allocations.lock().unwrap().remove(&scratch);
        }
        result
    }

    fn call_guest(self: &Arc<Self>, address: u32, args: &[u32]) -> io::Result<u32> {
        let mut stack = ExecutableMapping::allocate_x86(128 * 1024, 0)?;
        let start = stack.base() as u32;
        let end = start + stack.size() as u32;
        let mut registers = Registers::default();
        registers.ip = address;
        registers.sp = end - 128;
        unsafe {
            let words = stack.as_mut_ptr().add(stack.size() - 128).cast::<u32>();
            words.write(self.gates.exit());
            ptr::copy_nonoverlapping(args.as_ptr(), words.add(1), args.len());
        }
        self.drive(&mut registers, start, end)
    }

    fn run_thread(
        self: &Arc<Self>,
        registers: &mut Registers,
        start: u32,
        end: u32,
        attach: u32,
        detach: u32,
    ) -> io::Result<u32> {
        let (template, zero_fill) = self.tls.as_ref().map_or((&[][..], 0), k::StaticTls::template);
        let tls_offset = 0x2000usize;
        let size = tls_offset
            .checked_add(template.len())
            .and_then(|n| n.checked_add(zero_fill.max(1)))
            .ok_or_else(|| io::Error::other("x86 TLS block size overflow"))?;
        let mut environment = ExecutableMapping::allocate_x86(size, 0)?;
        let teb = environment.base() as u32;
        let vector = teb + 0x1000;
        let peb = teb + 0x1100;
        let process_parameters = teb + 0x1500;
        let block = teb + tls_offset as u32;
        let command_line = self.command_line[0];
        let command_line_bytes = unsafe { k::lstrlenW(command_line as *const u16) } * 2;
        unsafe {
            for (offset, value) in [
                (0, u32::MAX),
                (4, end),
                (8, start),
                (0x18, teb),
                (0x20, std::process::id()),
                (0x24, k::GetCurrentThreadId()),
                (0x2c, vector),
                (0x30, peb),
                (0x1000, block),
                (0x1108, self.base),
                (0x1110, process_parameters),
                // RTL_USER_PROCESS_PARAMETERS uses absolute pointers when normalized.
                (0x1500, 0x48),
                (0x1504, 0x48),
                (0x1508, 1),
                (0x1540, command_line_bytes as u32 | (((command_line_bytes + 2) as u32) << 16)),
                (0x1544, command_line),
            ] {
                (teb as *mut u32).add(offset / 4).write(value);
            }
            ptr::copy_nonoverlapping(
                template.as_ptr(),
                environment.as_mut_ptr().add(tls_offset),
                template.len(),
            );
        }
        struct RestoreTeb(u32, u32);
        impl Drop for RestoreTeb {
            fn drop(&mut self) {
                TEB32_SELECTOR.set(self.0);
                TEB32_PEB.set(self.1);
            }
        }
        let segment = TebSegment::new(teb)?;
        let _errors = unsafe {
            mead_rt::attach_guest_error_slots((teb + 0x34) as *mut u32, (teb + 0xbf4) as *mut i32)
        };
        let _restore = RestoreTeb(TEB32_SELECTOR.replace(segment.selector()), TEB32_PEB.replace(peb));
        let result = (|| {
            if let Some(tls) = &self.tls {
                self.run_tls_callbacks(tls, start, end, attach)?;
            }
            let code = self.drive(registers, start, end)?;
            if let Some(tls) = &self.tls {
                self.run_tls_callbacks(tls, start, end, detach)?;
            }
            Ok(code)
        })();
        let cleanup = error_info::clear(self);
        threading_info::clear(self);
        result.and_then(|code| cleanup.map(|()| code))
    }

    fn run_tls_callbacks(
        self: &Arc<Self>,
        tls: &k::StaticTls,
        start: u32,
        end: u32,
        reason: u32,
    ) -> io::Result<()> {
        for &rva in tls.callbacks() {
            let mut callback = Registers::default();
            callback.ip = self.base + rva;
            // Leave the thread entry frame (including its arguments) intact.
            callback.sp = end - 256;
            unsafe {
                (callback.sp as *mut [u32; 4]).write([self.gates.exit(), self.base, reason, 0]);
            }
            self.drive(&mut callback, start, end)?;
        }
        Ok(())
    }

    unsafe fn browse_folder(&self, pointer: u32) -> u32 {
        if pointer == 0 {
            return 0;
        }
        let info = unsafe { (pointer as *const [u32; 8]).read_unaligned() };
        let title = unsafe { mead_rt::wide_to_string(info[3] as *const u16) }
            .unwrap_or_else(|| "Choose installation folder".into());
        let result = (|| {
            let root = f::installer_destination(r"C:\").ok()?.canonicalize().ok()?;
            let selected = mead_host::linux_dialogs::choose_folder(&title, &root)?
                .canonicalize()
                .ok()?;
            let relative = selected.strip_prefix(&root).ok()?;
            let guest = format!(r"C:\{}", relative.to_str()?.replace('/', "\\"));
            let units: Vec<_> = guest.encode_utf16().chain([0]).collect();
            if units.len() > 260 {
                return None;
            }
            let token = ExecutableMapping::allocate_x86(1, 0).ok()?;
            let handle = token.base() as u32;
            if info[2] != 0 {
                let name = selected
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("C:");
                let display: Vec<_> = name.encode_utf16().take(259).chain([0]).collect();
                unsafe {
                    ptr::copy_nonoverlapping(display.as_ptr(), info[2] as *mut u16, display.len())
                };
            }
            self.folders.lock().unwrap().insert(handle, (token, units));
            Some(handle)
        })();
        result.unwrap_or(0)
    }

    fn report_error(&self, error: io::Error) {
        let mut current = self.error.lock().unwrap();
        if current.is_none() {
            eprintln!("error: x86 callback or worker: {error}");
            *current = Some(error);
            drop(current);
            mead_winapi::user32::abort_current_modal();
            mead_winapi::user32::PostThreadMessageW(self.main_thread, 0, 0, 0);
        }
    }

    unsafe fn create_thread(self: &Arc<Self>, arguments: &[u32]) -> u32 {
        if arguments[0] != 0 || arguments[2] == 0 || arguments[4] & !0x10004 != 0 {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let start = (arguments[4] & 4 != 0).then(|| Arc::new(ThreadStart::default()));
        let data = Box::into_raw(Box::new(Worker {
            runtime: Arc::clone(self),
            address: arguments[2],
            parameter: arguments[3],
            stack_size: (arguments[1] as usize).max(STACK_SIZE),
            start: start.clone(),
        }));
        let handle = unsafe {
            k::CreateThread(
                ptr::null(),
                0,
                worker_start as *const () as usize,
                data as usize,
                0,
                arguments[5] as *mut u32,
            )
        };
        if handle == 0 {
            drop(unsafe { Box::from_raw(data) });
        } else if let Some(start) = start {
            self.suspended.lock().unwrap().insert(handle as u32, start);
        }
        handle as u32
    }

    unsafe fn stream_edit(
        self: &Arc<Self>,
        window: u32,
        format: u32,
        stream: u32,
    ) -> io::Result<u32> {
        if stream == 0 {
            return Ok(0);
        }
        let [cookie, _, procedure] = unsafe { (stream as *const [u32; 3]).read_unaligned() };
        if procedure == 0 || !matches!(format & 0xf, 1..=3) {
            return Ok(0);
        }
        let mut buffer = ExecutableMapping::allocate_x86(8192, 0)?;
        let address = buffer.as_mut_ptr();
        let count = unsafe { address.add(4096).cast::<u32>() };
        let mut bytes = Vec::new();
        loop {
            unsafe { count.write(0) };
            let code = unsafe {
                window_callback(
                    self as *const Arc<Self> as usize,
                    procedure,
                    [cookie as usize, address as usize, 4096, count as usize],
                )
            } as u32;
            if let Some(error) = self.error.lock().unwrap().take() {
                return Err(error);
            }
            let length = unsafe { count.read() } as usize;
            if code != 0 || length > 4096 || bytes.len() + length > 16 * 1024 * 1024 {
                unsafe {
                    (stream as *mut u32)
                        .add(1)
                        .write_unaligned(if code == 0 { 87 } else { code })
                };
                return Ok(0);
            }
            if length == 0 {
                break;
            }
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(address, length) });
        }
        let mut text: Vec<u16> = if matches!(format & 0xf, 2 | 3) {
            rtf::plain_text(&bytes)
        } else if format & 0x10 != 0 {
            bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect()
        } else {
            String::from_utf8_lossy(&bytes).encode_utf16().collect()
        };
        let count = text.len() as u32;
        text.push(0);
        unsafe {
            (stream as *mut u32).add(1).write_unaligned(0);
            mead_winapi::user32::SetWindowTextW(window as usize, text.as_ptr());
        }
        Ok(count)
    }

    fn drive(self: &Arc<Self>, registers: &mut Registers, start: u32, end: u32) -> io::Result<u32> {
        registers.fs_selector = TEB32_SELECTOR.get();
        loop {
            let id = {
                let _fpu = crt::apply_fpu(self);
                unsafe { self.gates.resume(registers) }?
            };
            let Some(id) = id else { break };
            let dynamic_import;
            let import = if let Some(import) = self.table.get(id) {
                import
            } else {
                dynamic_import = self.dlls.lock().unwrap().imports.get(id - self.table.len()).cloned()
                    .ok_or_else(|| io::Error::other("invalid import gate"))?;
                &dynamic_import
            };
            if cfg!(debug_assertions) && self.trace {
                mead_rt::log!(format_args!("x86 {}!{}", import.dll, import.name));
            }
            let unsupported = || {
                io::Error::other(format!(
                    "unimplemented x86 import {}!{}",
                    import.dll, import.name
                ))
            };
            let words = stack_words(registers.sp, start, end)?;
            if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "ExitProcess" | "ExitThread")
            {
                return Ok(words[1]);
            }
            if dll::cxx_runtime(&import.dll) && !crt::handles_export(&import.dll, import.name.as_bytes()) {
                if let Some(address) = dll::runtime_import(self, import) {
                    // Resume at the native PE32 export with the original guest call frame.
                    registers.ip = address;
                    continue;
                }
            }
            if import.name == "RtlUnwind"
                && ["ntdll.dll", "kernel32.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                self.unwind_x86(registers, &words, start..end)?;
                continue;
            }
            if import.name == "RaiseFailFastException"
                && (import.dll.eq_ignore_ascii_case("kernel32.dll")
                    || import.dll.eq_ignore_ascii_case("kernelbase.dll")
                    || import.dll.to_ascii_lowercase().starts_with("api-ms-win-core-errorhandling-"))
            {
                // The exception code is the first field in both record layouts.
                unsafe { k::RaiseFailFastException(words[1] as *const u8, words[2] as *const u8, words[3]) };
            }
            if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "RaiseException"
                && self.dispatch_raised_exception(registers, &words)?
            {
                continue;
            }
            if cfg!(debug_assertions) && self.trace && import.name == "RaiseException" {
                let data = if words[3] <= 15 && words[4] != 0 {
                    unsafe { std::slice::from_raw_parts(words[4] as *const u32, words[3] as usize) }
                } else {
                    &[]
                };
                mead_rt::log!(format_args!(
                    "x86 exception {:#x}, flags {:#x}, return {:#x}, parameters {data:x?}",
                    words[1], words[2], words[0]
                ));
                if words[1] == 0x0eed_fade && data.len() >= 2 {
                    let allocations = self.allocations.lock().unwrap();
                    let object = data[1];
                    if allocations.range_for(object, 8) {
                        let text = unsafe { ((object + 4) as *const u32).read_unaligned() };
                        if text >= 4 && allocations.range_for(text - 4, 4) {
                            let size = unsafe { ((text - 4) as *const u32).read_unaligned() };
                            if size <= 4096 && allocations.range_for(text, size * 2) {
                                let text = unsafe {
                                    std::slice::from_raw_parts(text as *const u16, size as usize)
                                };
                                mead_rt::log!(format_args!(
                                    "Delphi exception message: {}",
                                    String::from_utf16_lossy(text)
                                ));
                            }
                        }
                    }
                }
            }
            let continue_status = if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && matches!(import.name.as_str(), "NtContinue" | "ZwContinue")
            {
                match unsafe { continue_x86_context(registers, words[1]) } {
                    Ok(()) => {
                        if words[2] != 0 {
                            self.dispatch_apcs(0)?;
                        }
                        continue;
                    }
                    Err(status) => Some(status),
                }
            } else {
                None
            };
            let (count, value) = if let Some(status) = continue_status {
                (2, status)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "RaiseException"
                && matches!(words[1], 0x4008_0201 | 0x4008_0202)
            {
                // An unhandled WinRT error notification is continuable.
                (4, 0)
            } else if ["kernel32.dll", "kernelbase.dll", "ntdll.dll"]
                .iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
                && matches!(import.name.as_str(), "CaptureStackBackTrace" | "RtlCaptureStackBackTrace")
            {
                let args = words[1..5].try_into().unwrap();
                (4, unsafe {
                    capture_x86_backtrace(words[0], registers.frame_pointer(), registers.sp..end, args)
                })
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && import.name == "RtlWalkFrameChain"
            {
                let skip = words[3] >> 8;
                let args = [skip, words[2].saturating_sub(skip), words[1], 0];
                (3, unsafe {
                    capture_x86_backtrace(words[0], registers.frame_pointer(), registers.sp..end, args)
                })
            } else if (task_allocator::offset(self)..self.table.len()).contains(&id) {
                let slot = id - task_allocator::offset(self);
                (task_allocator::ARGS[slot], unsafe { task_allocator::call(self, slot, &words[1..]) })
            } else if id == site::thread_ref_offset(self) + site::SHELL_START_SLOT {
                return site::run_shell_start();
            } else if (site::thread_ref_offset(self)..task_allocator::offset(self)).contains(&id) {
                let slot = id - site::thread_ref_offset(self);
                (site::THREAD_REF_ARGS[slot], unsafe { site::thread_ref_call(self, slot, &words[1..]) })
            } else if (threading_info::gate_offset(self)..site::thread_ref_offset(self)).contains(&id) {
                let slot = id - threading_info::gate_offset(self);
                (threading_info::ARGS[slot], unsafe { threading_info::call(self, slot, &words[1..]) })
            } else if (error_info::gate_offset(self)..threading_info::gate_offset(self)).contains(&id) {
                let slot = id - error_info::gate_offset(self);
                (error_info::ARGS[slot], unsafe { error_info::call(self, slot, &words[1..]) })
            } else if (shell_item::array_offset(self)..error_info::gate_offset(self)).contains(&id) {
                let slot = id - shell_item::array_offset(self);
                (shell_item::ARRAY_ARGS[slot], unsafe { shell_item::call_array(self, slot, &words[1..]) }?)
            } else if (shell_item::enum_offset(self)..shell_item::array_offset(self)).contains(&id) {
                let slot = id - shell_item::enum_offset(self);
                (shell_item::ENUM_ARGS[slot], unsafe { shell_item::call_enum(self, slot, &words[1..]) })
            } else if (shell_item::bag_offset(self)..shell_item::enum_offset(self)).contains(&id) {
                let slot = id - shell_item::bag_offset(self);
                (shell_item::BAG_ARGS[slot], unsafe { shell_item::call_bag(self, slot, &words[1..]) })
            } else if (shell_item::named_offset(self)..shell_item::bag_offset(self)).contains(&id) {
                let slot = id - shell_item::named_offset(self);
                (shell_item::NAMED_ARGS[slot], unsafe { shell_item::call_named(self, slot, &words[1..]) })
            } else if (shell_item::capability_offset(self)..shell_item::named_offset(self)).contains(&id) {
                let slot = id - shell_item::capability_offset(self);
                (shell_item::CAPABILITY_ARGS[slot], unsafe { shell_item::call_capability(self, slot, &words[1..]) })
            } else if (shell_item::store_offset(self)..shell_item::capability_offset(self)).contains(&id) {
                let (interface, base, args) = if id >= shell_item::factory_offset(self) {
                    (shell_item::PropertyInterface::Factory, shell_item::factory_offset(self), shell_item::FACTORY_ARGS.as_slice())
                } else if id >= shell_item::system_offset(self) {
                    (shell_item::PropertyInterface::System, shell_item::system_offset(self), shell_item::SYSTEM_ARGS.as_slice())
                } else if id >= shell_item::enum_type_offset(self) {
                    (shell_item::PropertyInterface::EnumTypeList, shell_item::enum_type_offset(self), shell_item::ENUM_TYPE_ARGS.as_slice())
                } else if id >= shell_item::description_offset(self) {
                    (shell_item::PropertyInterface::Description, shell_item::description_offset(self), shell_item::DESCRIPTION_ARGS.as_slice())
                } else if id >= shell_item::list_offset(self) {
                    (shell_item::PropertyInterface::List, shell_item::list_offset(self), shell_item::LIST_ARGS.as_slice())
                } else {
                    (shell_item::PropertyInterface::Store, shell_item::store_offset(self), shell_item::STORE_ARGS.as_slice())
                };
                let slot = id - base;
                (args[slot], unsafe { shell_item::call_property(self, interface, slot, &words[1..]) })
            } else if (shell_item::gate_offset(self)..shell_item::store_offset(self)).contains(&id) {
                let slot = id - shell_item::gate_offset(self);
                (shell_item::ARGS[slot], unsafe { shell_item::call(self, slot, &words[1..]) }?)
            } else if (self.shell_folder_offset..self.table.len()).contains(&id) {
                let slot = id - self.shell_folder_offset;
                if slot < shell_folder::ARGS.len() {
                    (shell_folder::ARGS[slot], unsafe { shell_folder::call(self, slot, &words[1..]) })
                } else {
                    let slot = slot - shell_folder::ARGS.len();
                    if slot < shell_folder::ENUM_ARGS.len() {
                        (shell_folder::ENUM_ARGS[slot], unsafe { shell_folder::enumerator_call(self, slot, &words[1..]) })
                    } else {
                        let slot = slot - shell_folder::ENUM_ARGS.len();
                        if slot < shell_data::ARGS.len() {
                            (shell_data::ARGS[slot], unsafe { shell_data::call(self, slot, &words[1..]) }?)
                        } else {
                            let slot = slot - shell_data::ARGS.len();
                            (shell_folder::INFO_ARGS[slot], unsafe { shell_folder::info_call(self, slot, &words[1..]) })
                        }
                    }
                }
            } else if (self.lock_bytes_offset..self.shell_folder_offset).contains(&id) {
                let slot = id - self.lock_bytes_offset;
                if slot < lock_bytes::ARGS.len() {
                    (lock_bytes::ARGS[slot], unsafe { lock_bytes::call(self, slot, &words[1..]) })
                } else {
                    let slot = slot - lock_bytes::ARGS.len();
                    (lock_bytes::STREAM_ARGS[slot], unsafe { lock_bytes::call_stream(self, slot, &words[1..]) })
                }
            } else if (self.xml_offset..self.lock_bytes_offset).contains(&id) {
                let slot = id - self.xml_offset;
                (self.xml_args[slot], msxml::call(self, slot, &words[1..]))
            } else if (self.com_offset..self.xml_offset).contains(&id) {
                let (method, count) = shell_link::METHODS[id - self.com_offset];
                (count, unsafe {
                    shell_link::call(self, method, &words[1..])
                })
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "SignalObjectAndWait"
            {
                let result = mead_winapi::sync::signal_and_wait(
                    x86_handle(words[1]), x86_handle(words[2]), words[3], words[4] != 0,
                );
                if result == 0xc0 {
                    self.dispatch_apcs(0)?;
                }
                (4, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "WaitForSingleObjectEx" | "WaitForMultipleObjectsEx")
            {
                let (argc, result) = if import.name == "WaitForSingleObjectEx" {
                    (3, mead_winapi::sync::wait_objects(&[x86_handle(words[1])], false, words[2], words[3] != 0))
                } else if words[1] == 0 || words[1] > 64 || words[2] == 0 {
                    mead_rt::set_guest_last_error(87);
                    (5, u32::MAX)
                } else {
                    let handles: Vec<_> = (0..words[1])
                        .map(|i| unsafe { x86_handle((words[2] as *const u32).add(i as usize).read_unaligned()) })
                        .collect();
                    (5, mead_winapi::sync::wait_objects(&handles, words[3] != 0, words[4], words[5] != 0))
                };
                if result == 0xc0 {
                    self.dispatch_apcs(0)?;
                }
                (argc, result)
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && matches!(import.name.as_str(), "NtSignalAndWaitForSingleObject" | "ZwSignalAndWaitForSingleObject")
            {
                let millis = unsafe { mead_winapi::ntdll::wait_timeout_millis(words[4] as *const i64) };
                let result = mead_winapi::ntdll::object_wait_status(|| {
                    mead_winapi::sync::signal_and_wait(
                        x86_handle(words[1]), x86_handle(words[2]), millis, words[3] as u8 != 0,
                    )
                });
                if result == 0xc0 {
                    self.dispatch_apcs(0)?;
                }
                (4, result as u32)
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && matches!(import.name.as_str(), "NtWaitForSingleObject" | "NtWaitForMultipleObjects")
            {
                let a = &words[1..];
                let (argc, result) = if import.name == "NtWaitForSingleObject" {
                    let timeout = unsafe { mead_winapi::ntdll::wait_timeout_millis(a[2] as *const i64) };
                    (3, mead_winapi::ntdll::object_wait_status(|| {
                        mead_winapi::sync::wait_objects(&[x86_handle(a[0])], false, timeout, a[1] as u8 != 0)
                    }))
                } else if a[0] == 0 || a[0] > 64 || a[1] == 0 || a[2] > 1 {
                    (5, 0xc000_000du32 as i32)
                } else {
                    let timeout = unsafe { mead_winapi::ntdll::wait_timeout_millis(a[4] as *const i64) };
                    let handles: Vec<_> = (0..a[0])
                        .map(|i| unsafe { x86_handle((a[1] as *const u32).add(i as usize).read_unaligned()) })
                        .collect();
                    (5, mead_winapi::ntdll::object_wait_status(|| {
                        mead_winapi::sync::wait_objects(&handles, a[2] == 0, timeout, a[3] as u8 != 0)
                    }))
                };
                if result == 0xc0 {
                    self.dispatch_apcs(0)?;
                }
                (argc, result as u32)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "SleepEx" {
                let result = if words[2] == 0 {
                    k::linux_apc::sleep_nonalertable(words[1]);
                    0
                } else if self.dispatch_apcs(words[1])? {
                    0xc0
                } else {
                    0
                };
                (2, result)
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && matches!(import.name.as_str(), "NtDelayExecution" | "ZwDelayExecution")
            {
                let interval = words[2] as *const i64;
                let status = if words[1] as u8 != 0 {
                    let duration = unsafe { mead_winapi::ntdll::delay_execution_timeout(interval) };
                    let first = k::linux_apc::take_apc_for(duration);
                    if self.dispatch_pending_apcs(first)? { 0xc0 } else { 0 }
                } else {
                    unsafe { mead_winapi::ntdll::NtDelayExecution(0, interval) as u32 }
                };
                (2, status)
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll")
                && matches!(import.name.as_str(), "NtTestAlert" | "ZwTestAlert")
            {
                self.dispatch_apcs(0)?;
                (0, 0)
            } else if is_etw_provider_dll(&import.dll)
                && matches!(import.name.as_str(), "EventRegister" | "EtwEventRegister")
            {
                (4, self.register_etw_provider(&words[1..]))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "UnhandledExceptionFilter"
            {
                let result = mead_winapi::kernel32::dispatch_unhandled_exception(|filter| {
                    self.call_guest(filter as u32, &[words[1]]).map(|result| result as i32)
                })?;
                (1, result as u32)
            } else if crt::handles_export(&import.dll, import.name.as_bytes()) {
                if let Some(code) = crt::exit_status(self, &import.name, words[1])? {
                    return Ok(code);
                }
                // PE32 CRT exports use cdecl. The caller removes the arguments.
                if matches!(import.name.as_str(), "_lseeki64" | "_telli64" | "_filelengthi64") {
                    let result = crt::dispatch_descriptor64(self, &import.name, &words[1..]);
                    registers.dx = (result >> 32) as u32;
                    (0, result as u32)
                } else {
                    (0, crt::dispatch(self, &import.name, &words[1..])?.ok_or_else(unsupported)?)
                }
            } else if import.name == "CoGetObjectContext"
                && matches!(import.dll.to_ascii_lowercase().as_str(), "ole32.dll" | "combase.dll")
            {
                (2, unsafe { threading_info::get(self, words[1], words[2]) })
            } else if import.dll.eq_ignore_ascii_case("cabinet.dll") {
                // FDI exports are cdecl. The guest caller removes their arguments.
                (0, cabinet::dispatch(self, &import.name, &words[1..]).ok_or_else(unsupported)?)
            } else if import.name == "RoCaptureErrorContext"
                && module_token(&import.dll).checked_sub(MODULE_TOKEN)
                    .and_then(|index| MODULES.get(index as usize)) == Some(&"combase.dll")
            {
                (1, error_info::capture(self, words[1], words[0], registers.frame_pointer(), registers.sp, end)?)
            } else if matches!(import.name.as_str(), "GetErrorInfo" | "SetErrorInfo"
                | "GetRestrictedErrorInfo" | "SetRestrictedErrorInfo" | "RoGetMatchingRestrictedErrorInfo" | "RoClearError"
                | "RoGetErrorReportingFlags" | "RoSetErrorReportingFlags" | "RoReportUnhandledError" | "RoFailFastWithErrorContext"
                | "RoOriginateError" | "RoOriginateErrorW" | "RoTransformError" | "RoTransformErrorW"
                | "WindowsCreateString"
                | "WindowsCreateStringReference" | "WindowsDeleteString"
                | "WindowsGetStringLen" | "WindowsGetStringRawBuffer" | "WindowsStringHasEmbeddedNull"
                | "WindowsDuplicateString" | "WindowsIsStringEmpty"
                | "WindowsPreallocateStringBuffer" | "WindowsPromoteStringBuffer" | "WindowsDeleteStringBuffer"
                | "WindowsCompareStringOrdinal" | "WindowsConcatString"
                | "WindowsInspectString" | "WindowsInspectString2"
                | "WindowsSubstring" | "WindowsSubstringWithSpecifiedLength"
                | "WindowsTrimStringStart" | "WindowsTrimStringEnd" | "WindowsReplaceString")
                && matches!(module_token(&import.dll).checked_sub(MODULE_TOKEN)
                    .and_then(|index| MODULES.get(index as usize)),
                    Some(&"oleaut32.dll" | &"combase.dll"))
            {
                unsafe { error_info::dispatch(self, &import.name, &words[1..]) }?
            } else if import.dll.eq_ignore_ascii_case("oleaut32.dll") && import.name == "DispGetParam" {
                (5, unsafe { self.dispatch_get_param(&words[1..6]) }?)
            } else if import.dll.eq_ignore_ascii_case("oleaut32.dll")
                && matches!(import.name.as_str(), "VariantChangeType" | "VariantChangeTypeEx")
            {
                let count = if import.name == "VariantChangeTypeEx" { 5 } else { 4 };
                (count as u32, unsafe { self.change_variant_type(words[1], words[2], words[count - 1] as u16, words[count] as u16) }?)
            } else if import.dll.eq_ignore_ascii_case("oleaut32.dll") && import.name == "VariantCopyInd" {
                let result = unsafe { self.copy_indirect_variant(words[1], words[2]) }?;
                (2, result)
            } else if import.dll.eq_ignore_ascii_case("oleaut32.dll")
                && matches!(import.name.as_str(), "DispGetIDsOfNames" | "DispInvoke")
            {
                let invoke = import.name == "DispInvoke";
                let count = if invoke { 8 } else { 4 };
                let mut args = [0u32; 8];
                args[..count].copy_from_slice(&words[1..=count]);
                if invoke {
                    args.swap(0, 1);
                    args[3] &= 0xffff;
                }
                let info = args[0];
                let status = if info == 0 {
                    0x8007_0057
                } else {
                    let table = unsafe { (info as *const u32).read_unaligned() } as *const u32;
                    let method = unsafe { table.add(if invoke { 11 } else { 10 }).read_unaligned() };
                    self.call_guest(method, &args[..count])?
                };
                (count as u32, status)
            } else if import.dll.eq_ignore_ascii_case("oleaut32.dll")
                && matches!(import.name.as_str(), "VariantCopy" | "VariantClear")
            {
                let copy = import.name == "VariantCopy";
                let destination = words[1];
                let result = unsafe {
                    automation_variant_with_callbacks(
                        &self.allocations, destination, copy.then_some(words[2]),
                        |method, object| self.call_guest(method, &[object]).map(|_| ()),
                    )
                }?;
                (if copy { 2 } else { 1 }, result)
            } else if matches!(import.name.as_str(), "SHCreateStreamOnFileA" | "SHCreateStreamOnFileW" | "SHCreateStreamOnFileEx")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                let count = if import.name.ends_with("Ex") { 6 } else { 3 };
                (count, unsafe { lock_bytes::create_file_stream(self, &import.name, &words[1..]) })
            } else if matches!(import.name.as_str(), "SHOpenRegStreamA" | "SHOpenRegStreamW" | "SHOpenRegStream2A" | "SHOpenRegStream2W")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                (4, unsafe { lock_bytes::create_registry_stream(self, &import.name, &words[1..]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "ILLoadFromStream" | "ILSaveToStream")
            {
                (2, unsafe { lock_bytes::pidl_stream(self, import.name == "ILSaveToStream", words[1], words[2]) })
            } else if import.dll.eq_ignore_ascii_case("shlwapi.dll")
                && matches!(import.name.as_str(), "IStream_ReadPidl" | "IStream_WritePidl")
            {
                (2, unsafe { lock_bytes::pidl_stream(self, import.name == "IStream_WritePidl", words[1], words[2]) })
            } else if matches!(import.name.as_str(), "StrRetToStrA" | "StrRetToBufA" | "StrRetToStrW" | "StrRetToBSTR" | "StrRetToBufW")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                let buffer = import.name.starts_with("StrRetToBuf");
                let ansi = import.name.ends_with('A');
                let status = (|| {
                    let out = words[3];
                    if out == 0 || buffer && words[4] == 0 {
                        return 0x8000_4005;
                    }
                    if ansi {
                        return unsafe { site::strret_ansi(self, &words[1..], buffer) };
                    }
                    unsafe {
                        if buffer { (out as *mut u16).write_unaligned(0) }
                        else { (out as *mut u32).write_unaligned(0) }
                    }
                    let Some((units, owned)) = (unsafe {
                        mead_winapi::ole::strret::decode(words[1] as *const u8, words[2] as *const u8, true)
                    }) else {
                        return 0x8000_4005;
                    };
                    if owned != 0 {
                        self.allocations.lock().unwrap().remove(&(owned as u32));
                    }
                    if buffer {
                        return unsafe {
                            mead_winapi::ole::strret::write_buffer(&units, out as *mut u16, words[4], owned != 0)
                        } as u32;
                    }
                    let bstr = import.name == "StrRetToBSTR";
                    let address = if bstr {
                        unsafe { allocate_bstr(&self.allocations, 0, units.len() as u32 - 1) }
                    } else {
                        low_allocate(&self.allocations, units.len() * 2)
                    };
                    if address == 0 {
                        return 0x8007_000e;
                    }
                    unsafe {
                        (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len());
                        (out as *mut u32).write_unaligned(address);
                    }
                    0
                })();
                (if buffer { 4 } else { 3 }, status)
            } else if matches!(import.name.as_str(), "SHStrDupA" | "SHStrDupW")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                let status = (|| {
                    let output = words[2] as *mut u32;
                    if output.is_null() {
                        return 0x8007_0057;
                    }
                    unsafe { output.write_unaligned(0) };
                    let Some(units) = (unsafe {
                        f::shell_string_units(words[1] as *const u8, import.name == "SHStrDupW")
                    }) else {
                        return 0x8007_0057;
                    };
                    let address = low_allocate(&self.allocations, units.len() * 2);
                    if address == 0 {
                        return 0x8007_000e;
                    }
                    unsafe {
                        (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len());
                        output.write_unaligned(address);
                    }
                    0
                })();
                (2, status)
            } else if matches!(import.name.as_str(), "SHCreateThread" | "SHCreateThreadWithHandle" | "SHReleaseThreadRef")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                if import.name == "SHReleaseThreadRef" {
                    site::release_thread_reference(self)?;
                    (0, 0)
                } else {
                    let with_handle = import.name == "SHCreateThreadWithHandle";
                    (if with_handle { 5 } else { 4 }, unsafe { site::create_shell_thread(self, &words[1..], with_handle) }?)
                }
            } else if import.name == "SHCreateThreadRef"
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                (2, unsafe { site::create_thread_ref(self, words[1], words[2]) })
            } else if matches!(import.name.as_str(), "GetProcessReference" | "SetProcessReference"
                    | "SHGetInstanceExplorer" | "SHSetInstanceExplorer" | "_SHGetInstanceExplorer"
                    | "SHGetThreadRef" | "SHSetThreadRef")
                && ["shlwapi.dll", "shcore.dll", "shell32.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                unsafe { site::reference(self, &import.name, words[1]) }?
            } else if import.name == "QISearch"
                && ["shlwapi.dll", "kernelbase.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                (4, unsafe { site::qi_search(self, &words[1..]) }?)
            } else if matches!(import.name.as_str(), "IUnknown_GetSite" | "IUnknown_SetSite" | "IUnknown_QueryService" | "IUnknown_GetWindow" | "IUnknown_AtomicRelease" | "IUnknown_Set" | "IUnknown_GetClassID")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                unsafe { site::dispatch(self, &import.name, &words[1..]) }?
            } else if matches!(import.name.as_str(), "IStream_Copy" | "IStream_Read" | "IStream_Write" | "IStream_Reset" | "IStream_Size" | "SHIsEmptyStream")
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                unsafe { lock_bytes::shell_stream_helper(self, &import.name, &words[1..]) }
            } else if import.name == "SHCreateStreamWrapper" && import.dll.eq_ignore_ascii_case("shlwapi.dll") {
                (4, unsafe { lock_bytes::create_stream_wrapper(self, &words[1..]) })
            } else if import.name == "SHCreateMemStream"
                && ["shlwapi.dll", "shcore.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                (2, unsafe { lock_bytes::create_memory_stream(self, words[1], words[2]) })
            } else if import.dll.eq_ignore_ascii_case("ole32.dll") && matches!(import.name.as_str(), "CreateILockBytesOnHGlobal" | "CreateStreamOnHGlobal")
                || import.dll.eq_ignore_ascii_case("combase.dll") && import.name == "CreateStreamOnHGlobal"
            {
                (3, unsafe { lock_bytes::create(self, &words[1..], import.name == "CreateStreamOnHGlobal") })
            } else if import.dll.eq_ignore_ascii_case("ole32.dll") && matches!(import.name.as_str(), "GetHGlobalFromILockBytes" | "GetHGlobalFromStream")
                || import.dll.eq_ignore_ascii_case("combase.dll") && import.name == "GetHGlobalFromStream"
            {
                (2, unsafe { lock_bytes::get_memory(self, &words[1..], import.name == "GetHGlobalFromStream") })
            } else if import.name == "SHGetMalloc" && import.dll.eq_ignore_ascii_case("shell32.dll") {
                (1, unsafe { task_allocator::get(self, 1, words[1]) })
            } else if import.name == "CoGetMalloc"
                && (import.dll.eq_ignore_ascii_case("ole32.dll") || import.dll.eq_ignore_ascii_case("combase.dll"))
            {
                (2, unsafe { task_allocator::get(self, words[1], words[2]) })
            } else if (import.dll.eq_ignore_ascii_case("ole32.dll") || import.dll.eq_ignore_ascii_case("combase.dll"))
                && matches!(import.name.as_str(), "CoCreateInstance" | "CoGetClassObject")
            {
                let factory = import.name == "CoGetClassObject";
                let status = (|| {
                    let mut args = [words[1], words[2], words[3], words[4], words[5]];
                    let context = args[if factory { 1 } else { 2 }];
                    let redirected = if args[0] == 0 {
                        None
                    } else {
                        let original = unsafe { (args[0] as *const [u8; 16]).read_unaligned() };
                        mead_winapi::ole::activation_treat_as(original, context)
                    };
                    let _class = if let Some(target) = redirected {
                        let Ok(mut mapping) = ExecutableMapping::allocate_x86(target.len(), 0) else {
                            if args[4] != 0 {
                                unsafe { (args[4] as *mut u32).write_unaligned(0) };
                            }
                            return 0x8007_000e;
                        };
                        unsafe { mapping.as_mut_ptr().cast::<[u8; 16]>().write_unaligned(target) };
                        args[0] = mapping.base() as u32;
                        Some(mapping)
                    } else {
                        None
                    };
                    if let Some(status) = unsafe { shell_item::activate_property_class(self, &args, factory) } {
                        return status;
                    }
                    if factory {
                        return unsafe { shell_link::class_object(self, &args) }.unwrap_or_else(|| {
                            if args[4] != 0 {
                                unsafe { (args[4] as *mut u32).write_unaligned(0) };
                            }
                            0x8004_0154 // REGDB_E_CLASSNOTREG
                        });
                    }
                    msxml::create(self, &args).unwrap_or_else(|| unsafe { shell_link::create(self, &args) })
                })();
                (5, status)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetProcAddress"
            {
                let module = words[1].checked_sub(MODULE_TOKEN)
                    .and_then(|index| MODULES.get(index as usize));
                let target = if module.is_none() {
                    let name = (words[2] > 0xffff).then(|| unsafe {
                        CStr::from_ptr(words[2] as *const std::ffi::c_char).to_bytes()
                    });
                    dll::export(self, words[1], name, words[2]).unwrap_or(0)
                } else if let Some(module) = module.filter(|module| crt::is_crt(module) || **module == "vcruntime140.dll") {
                    if words[2] <= 0xffff {
                        0
                    } else {
                        let name = unsafe { CStr::from_ptr(words[2] as *const i8) }.to_bytes();
                        crt::EXPORTS.iter()
                            .position(|symbol| symbol.as_bytes() == name && crt::handles_export(module, name))
                            .map_or(0, |index| self.gates.import(self.dynamic_offset + DYNAMIC.len() + index))
                    }
                } else if module == Some(&"cabinet.dll") {
                    let name = (words[2] > 0xffff).then(|| unsafe {
                        CStr::from_ptr(words[2] as *const std::ffi::c_char).to_bytes()
                    });
                    cabinet::EXPORTS.iter().position(|&(ordinal, export)| {
                        name.map_or(words[2] == ordinal, |name| name == export.as_bytes())
                    }).map_or(0, |slot| self.gates.import(self.cabinet_offset + slot))
                } else if module == Some(&"shell32.dll") && words[2] <= 0xffff {
                    shell32_pidl_export(words[2]).and_then(|name| {
                        DYNAMIC.iter().position(|&entry| entry == ("shell32.dll", name))
                    }).map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if module == Some(&"comctl32.dll") && words[2] == 17 {
                    DYNAMIC.iter().position(|&entry| entry == ("comctl32.dll", "InitCommonControls"))
                        .map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if module == Some(&"oleaut32.dll") && words[2] <= 0xffff {
                    oleaut32_ordinal_export(words[2] as u16).and_then(|name| {
                        DYNAMIC.iter().position(|&entry| entry == ("oleaut32.dll", name))
                    }).map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if module == Some(&"cmdext.dll") && matches!(words[2], 2 | 11) {
                    let name = if words[2] == 2 { "DoSHChangeNotify" } else { "ShellExecuteWorker" };
                    DYNAMIC.iter().position(|&entry| entry == ("cmdext.dll", name))
                        .map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if module == Some(&"shcore.dll") && words[2] <= 0xffff {
                    shcore_ordinal_export(words[2]).and_then(|name| {
                        DYNAMIC.iter().position(|&entry| entry == ("shcore.dll", name))
                    }).map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if module == Some(&"shlwapi.dll") && words[2] <= 0xffff {
                    shlwapi_stream_export(words[2]).and_then(|name| {
                        DYNAMIC.iter().position(|&entry| entry == ("shlwapi.dll", name))
                    }).map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                } else if words[2] > 0xffff {
                    let name =
                        unsafe { CStr::from_ptr(words[2] as *const std::ffi::c_char) }.to_bytes();
                    let module = words[1]
                        .checked_sub(MODULE_TOKEN)
                        .and_then(|index| MODULES.get(index as usize));
                    if let Some(address) = module.and_then(|dll| native_x86_import(&self.gates, dll, name)) {
                        address
                    } else {
                        let index = DYNAMIC
                            .iter()
                            .position(|(dll, symbol)| module == Some(dll) && symbol.as_bytes() == name);
                        if cfg!(debug_assertions) && self.trace {
                            mead_rt::log!(format_args!(
                                "x86 lookup {module:?}!{}: {}",
                                String::from_utf8_lossy(name),
                                index.is_some()
                            ));
                        }
                        index.map_or(0, |index| self.gates.import(self.dynamic_offset + index))
                    }
                } else {
                    0
                };
                if target == 0 {
                    mead_rt::set_guest_last_error(127);
                }
                (2, target)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "LoadLibraryW" | "LoadLibraryA" | "LoadLibraryExW" | "LoadLibraryExA"
                    | "GetModuleHandleW" | "GetModuleHandleA")
            {
                let ansi = import.name.ends_with('A');
                let name = if words[1] == 0 {
                    None
                } else if ansi {
                    Some(unsafe { CStr::from_ptr(words[1] as *const i8) }.to_string_lossy().into_owned())
                } else {
                    unsafe { mead_rt::wide_to_string(words[1] as *const u16) }
                };
                let lookup = import.name.starts_with("GetModuleHandle");
                let count = if import.name.starts_with("LoadLibraryEx") { 3 } else { 1 };
                let value = match name {
                    Some(name) => {
                        let builtin = module_token(&name);
                        let builtin_module = builtin.checked_sub(MODULE_TOKEN)
                            .and_then(|index| MODULES.get(index as usize));
                        if crt::is_crt(&name) || matches!(builtin_module, Some(&"msxml3.dll" | &"msxml6.dll" | &"vcruntime140.dll")) {
                            let external = if lookup { dll::find(self, &name) } else { dll::load(self, &name) };
                            external.unwrap_or(builtin)
                        } else if builtin != 0 { builtin }
                        else if lookup { dll::find(self, &name).unwrap_or(0) }
                        else { dll::load(self, &name).unwrap_or(0) }
                    }
                    None if lookup => self.base,
                    None => 0,
                };
                if cfg!(debug_assertions) && self.trace {
                    mead_rt::log!(format_args!("x86 {} -> {value:#x}", import.name));
                }
                if value == 0 { mead_rt::set_guest_last_error(126); }
                (count, value)
            } else if import.dll.eq_ignore_ascii_case("gdiplus.dll") && import.name == "GdiplusStartup" {
                let gate = |name| {
                    let index = DYNAMIC.iter().position(|entry| *entry == ("gdiplus.dll", name)).unwrap();
                    self.gates.import(self.dynamic_offset + index)
                };
                (3, gdiplus::startup(&words[1..], gate("NotificationHook"), gate("NotificationUnhook")))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(),
                    "EnumResourceTypesA" | "EnumResourceTypesW" | "EnumResourceNamesA"
                    | "EnumResourceNamesW" | "EnumResourceLanguagesA" | "EnumResourceLanguagesW")
            {
                self.enum_resources(&import.name, &words[1..])?
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && import.name == "GetClassInfoW" && words[1] == 0 && words[2] > 0xffff && words[3] != 0
                && builtin_class32(words[2])
            {
                let index = DYNAMIC.iter().position(|entry| *entry == ("user32.dll", "DefWindowProcW")).unwrap();
                let proc = self.gates.import(self.dynamic_offset + index);
                let info = [8u32, proc, 0, 0, 0, 0, 0x1006_0000, 0, 0, words[2]];
                unsafe { (words[3] as *mut [u32; 10]).write_unaligned(info) };
                (3, 1)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "DisableThreadLibraryCalls"
            {
                // The PE32 loader only delivers process attach and detach.
                let valid = dll::by_address(self, words[1]) == Some(words[1]);
                if !valid { mead_rt::set_guest_last_error(126); }
                (1, u32::from(valid))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "FreeLibrary" && dll::filename(self, words[1]).is_some()
            {
                (1, dll::free(self, words[1]).unwrap_or(0))
            } else if import.name == "RtlPcToFileHeader"
                && ["ntdll.dll", "kernel32.dll", "kernelbase.dll"]
                    .iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
            {
                let address = words[1];
                let image_base = {
                    let image = self._image.lock().unwrap();
                    let base = image.base() as u32;
                    address.checked_sub(base)
                        .filter(|&offset| (offset as usize) < image.size())
                        .map(|_| base)
                };
                let base = image_base.or_else(|| dll::by_address(self, address)).unwrap_or(0);
                if words[2] != 0 {
                    unsafe { (words[2] as *mut u32).write_unaligned(base) };
                }
                (2, base)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetModuleHandleExW" && words[1] != 0 && words[3] != 0
                && words[2] & 4 != 0 && dll::by_address(self, words[2]).is_some()
            {
                let module = dll::by_address(self, words[2]).unwrap_or(0);
                unsafe { (words[3] as *mut u32).write_unaligned(module) };
                (3, u32::from(module != 0))
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetModuleFileNameA" && words[1] != 0
                && dll::filename(self, words[1]).is_some()
            {
                let name = dll::filename(self, words[1]).unwrap_or_default();
                let capacity = words[3] as usize;
                if words[2] == 0 || capacity == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    let length = name.len().min(capacity - 1);
                    unsafe {
                        let output = words[2] as *mut u8;
                        ptr::copy_nonoverlapping(name.as_ptr(), output, length);
                        output.add(length).write(0);
                    }
                    if length != name.len() {
                        mead_rt::set_guest_last_error(122);
                        (3, words[3])
                    } else {
                        (3, length as u32)
                    }
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "GetModuleFileNameW" && words[1] != 0
                && dll::filename(self, words[1]).is_some()
            {
                let name = dll::filename(self, words[1]).unwrap_or_default();
                let units: Vec<_> = name.encode_utf16().collect();
                let capacity = words[3] as usize;
                if words[2] == 0 || capacity == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    let length = units.len().min(capacity - 1);
                    unsafe { mead_winapi::kernel32::write_wide_zero_terminated(words[2] as *mut u16, &units[..length]); }
                    if length != units.len() {
                        mead_rt::set_guest_last_error(122);
                        (3, words[3])
                    } else {
                        (3, length as u32)
                    }
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "CreateThread"
            {
                (6, unsafe { self.create_thread(&words[1..]) })
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "CreateThreadpoolTimer"
            {
                let (callback, context, environment) = (words[1], words[2], words[3]);
                if callback == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    let runtime = Arc::downgrade(self);
                    let handle = unsafe { k::create_threadpool_timer(environment as usize, true, move |instance, timer| {
                        if let Some(runtime) = runtime.upgrade() {
                            // Callback instances are opaque to the guest. The
                            // Win64 host pointer need not be addressable in PE32.
                            let instance = (instance as u32).max(1);
                            if let Err(error) = runtime.run_worker(callback, &[instance, context, timer as u32], STACK_SIZE) {
                                runtime.report_error(error);
                            }
                        }
                    }) };
                    (3, handle as u32)
                }
            } else if (import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "InitOnceExecuteOnce")
                || (import.dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "RtlRunOnceExecuteOnce")
            {
                let result = self.execute_once(words[1], words[2], words[3], words[4])?;
                if import.name.starts_with("Rtl") {
                    (4, result.map_or_else(mead_winapi::sync::run_once_status, |()| 0))
                } else {
                    (4, match result {
                        Ok(()) => 1,
                        Err(error) => {
                            if error != 31 {
                                mead_rt::set_guest_last_error(error);
                            }
                            0
                        }
                    })
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "ResumeThread"
            {
                let previous = if let Some(start) = self.suspended.lock().unwrap().remove(&words[1])
                {
                    *start.runnable.lock().unwrap() = true;
                    start.changed.notify_one();
                    1
                } else if unsafe { k::GetExitCodeThread(words[1] as usize, &mut 0) } != 0 {
                    0
                } else {
                    u32::MAX
                };
                (1, previous)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "GetTickCount64" {
                let ticks = k::GetTickCount64();
                registers.dx = (ticks >> 32) as u32;
                (0, ticks as u32)
            } else if import.dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "RtlGetSystemTimePrecise" {
                let ticks = mead_winapi::ntdll::RtlGetSystemTimePrecise();
                registers.dx = (ticks >> 32) as u32;
                (0, ticks as u32)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && import.name == "VerSetConditionMask"
            {
                // stdcall passes the mask in two stack words and returns it in EDX:EAX.
                let mask = u64::from(words[1]) | (u64::from(words[2]) << 32);
                let result = k::VerSetConditionMask(mask, words[3], words[4] as u8);
                registers.dx = (result >> 32) as u32;
                (4, result as u32)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "EnumDateFormatsA" | "EnumDateFormatsW"
                    | "EnumDateFormatsExA" | "EnumDateFormatsExW" | "EnumDateFormatsExEx"
                    | "EnumTimeFormatsA" | "EnumTimeFormatsW" | "EnumTimeFormatsEx")
            {
                let by_name = matches!(import.name.as_str(), "EnumDateFormatsExEx" | "EnumTimeFormatsEx");
                let date = import.name.starts_with("EnumDate");
                let result = if words[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else {
                    let pattern = if by_name {
                        unsafe { k::enum_date_time_pattern_by_name(words[2] as *const u16, words[3], date) }
                    } else {
                        k::enum_date_time_pattern(words[2], words[3], date)
                    };
                    let extra: &[u32] = match import.name.as_str() {
                        "EnumDateFormatsExEx" => &[1, words[4]],
                        "EnumTimeFormatsEx" => &[words[4]],
                        "EnumDateFormatsExA" | "EnumDateFormatsExW" => &[1],
                        _ => &[],
                    };
                    if let Some(pattern) = pattern {
                        self.enum_nls_names(words[1], [pattern.to_owned()], !import.name.ends_with('A'), extra)?
                    } else {
                        0
                    }
                };
                (if by_name { 4 } else { 3 }, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "EnumCalendarInfoA" | "EnumCalendarInfoW"
                    | "EnumCalendarInfoExA" | "EnumCalendarInfoExW" | "EnumCalendarInfoExEx")
            {
                let by_name = import.name == "EnumCalendarInfoExEx";
                let argument_count = if by_name { 6 } else { 4 };
                let success = if words[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else {
                    let (value, extra): (_, &[u32]) = match import.name.as_str() {
                        "EnumCalendarInfoExEx" => (unsafe {
                            k::enum_calendar_value_by_name(words[2] as *const u16, words[3], words[4] as *const u16, words[5])
                        }, &[1, 0, words[6]]),
                        "EnumCalendarInfoExA" | "EnumCalendarInfoExW" =>
                            (k::enum_calendar_value(words[2], words[3], words[4]), &[1]),
                        _ => (k::enum_calendar_value(words[2], words[3], words[4]), &[]),
                    };
                    if let Some(value) = value {
                        self.enum_nls_names(words[1], [value.to_owned()], !import.name.ends_with('A'), extra)?
                    } else {
                        0
                    }
                };
                (argument_count, success)
            } else if import.dll.eq_ignore_ascii_case("gdi32.dll")
                && matches!(import.name.as_str(), "EnumFontsW" | "EnumFontFamiliesW" | "EnumFontFamiliesExW")
            {
                let extended = import.name == "EnumFontFamiliesExW";
                let argc = if extended { 5 } else { 4 };
                if words[3] == 0 {
                    (argc, 0)
                } else {
                    let mut scratch = ExecutableMapping::allocate_x86(4096, 0)?;
                    let base = scratch.base() as usize;
                    let result = unsafe {
                        mead_winapi::user32::enumerate_fonts(words[2] as *const u8, extended, |entry, metric| {
                            ptr::copy_nonoverlapping(entry.as_ptr(), scratch.as_mut_ptr(), entry.len());
                            ptr::copy_nonoverlapping(metric.as_ptr(), scratch.as_mut_ptr().add(512), metric.len());
                            window_callback(
                                (self as *const Arc<Runtime>) as usize,
                                words[3],
                                [base, base + 512, 4, words[4] as usize],
                            ) as i32
                        })
                    };
                    (argc, result as u32)
                }
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && import.name == "EnumDisplayMonitors"
            {
                let mut scratch = ExecutableMapping::allocate_x86(4096, 0)?;
                let mut rect = [
                    0,
                    0,
                    mead_winapi::user32::GetSystemMetrics(78),
                    mead_winapi::user32::GetSystemMetrics(79),
                ];
                if words[2] != 0 {
                    let clip = unsafe { (words[2] as *const [i32; 4]).read_unaligned() };
                    rect = [
                        rect[0].max(clip[0]),
                        rect[1].max(clip[1]),
                        rect[2].min(clip[2]),
                        rect[3].min(clip[3]),
                    ];
                }
                let mut result = 1;
                if words[3] == 0 {
                    result = 0;
                } else if rect[0] < rect[2] && rect[1] < rect[3] {
                    unsafe { scratch.as_mut_ptr().cast::<[i32; 4]>().write(rect) };
                    let monitor = mead_winapi::user32::MonitorFromWindow(0, 1);
                    result = unsafe {
                        window_callback(
                            (self as *const Arc<Runtime>) as usize,
                            words[3],
                            [
                                monitor,
                                words[1] as usize,
                                scratch.base() as usize,
                                words[4] as usize,
                            ],
                        )
                    } as u32;
                }
                (4, result)
            } else if (import.dll.eq_ignore_ascii_case("shell32.dll")
                || import.dll.eq_ignore_ascii_case("propsys.dll"))
                && import.name == "SHGetPropertyStoreFromParsingName"
            {
                (5, unsafe { shell_item::store_from_path(self, &words[1..]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHCreateShellItemArrayFromDataObject" {
                (3, unsafe { shell_item::array_from_data_object(self, words[1], words[2], words[3]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHCreateShellItemArrayFromShellItem" {
                (3, unsafe { shell_item::array_from_item(self, words[1], words[2], words[3]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHCreateShellItemArray" {
                (5, unsafe { shell_item::array_with_parent(self, &words[1..]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHCreateShellItemArrayFromIDLists" {
                (3, unsafe { shell_item::array_from_id_lists(self, words[1], words[2], words[3]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "SHCreateItemInKnownFolder" | "SHCreateItemFromRelativeName")
            {
                let status = unsafe {
                    if import.name == "SHCreateItemInKnownFolder" {
                        shell_item::create_in_known_folder(self, &words[1..])
                    } else {
                        shell_item::create_from_relative_name(self, &words[1..])
                    }
                }?;
                (5, status)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "SHCreateItemWithParent" | "SHCreateShellItem")
            {
                let explicit_iid = import.name == "SHCreateItemWithParent";
                let count = if explicit_iid { 5 } else { 4 };
                (count, unsafe {
                    shell_item::create_with_parent(self, words[1], words[2], words[3],
                        explicit_iid.then_some(words[4]), words[count as usize])
                }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "SHCreateItemFromIDList" | "SHCreateItemFromParsingName")
            {
                let pidl = import.name == "SHCreateItemFromIDList";
                let count = if pidl { 3 } else { 4 };
                (count, unsafe {
                    shell_item::create(self, words[1], words[count as usize - 1], words[count as usize], pidl)
                })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetDesktopFolder" {
                (1, unsafe { shell_folder::desktop(self, words[1]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "SHBindToParent" | "SHBindToFolderIDListParent")
            {
                let extra = usize::from(import.name == "SHBindToFolderIDListParent");
                let folder = if extra == 1 { words[1] } else { 0 };
                (4 + extra as u32, unsafe { shell_folder::bind_parent(self, folder, &words[1 + extra..]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && import.name == "SHBrowseForFolderW"
            {
                (1, unsafe { self.browse_folder(words[1]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetItemFromDataObject" {
                (4, unsafe { shell_item::item_from_data_object(self, &words[1..]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetItemFromObject" {
                (3, unsafe { shell_item::item_from_object(self, words[1], words[2], words[3]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetIDListFromObject" {
                (2, unsafe { shell_folder::id_list_from_object(self, words[1], words[2]) }?)
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && import.name == "SHGetNameFromIDList"
            {
                let path = self.folders.lock().unwrap().get(&words[1]).map(|(_, path)| {
                    String::from_utf16_lossy(path.strip_suffix(&[0]).unwrap_or(path))
                });
                let path = path.or_else(|| unsafe {
                    mead_winapi::shell32::item_path(words[1] as *const u16)
                });
                (3, unsafe { shell_name32(&self.allocations, path.as_deref(), words[2], words[3]) })
            } else if import.dll.eq_ignore_ascii_case("shell32.dll")
                && matches!(import.name.as_str(), "SHGetPathFromIDListW" | "SHGetPathFromIDListA" | "SHGetPathFromIDListEx")
            {
                let extended = import.name == "SHGetPathFromIDListEx";
                let capacity = if extended { words[3] } else { 260 };
                let flags = if extended { words[4] } else { 0 };
                let output = words[2] as *mut u16;
                let folders = self.folders.lock().unwrap();
                let result = if output.is_null() || capacity == 0 {
                    0
                } else if !folders.contains_key(&words[1]) {
                    let item = words[1] as *const u16;
                    if import.name == "SHGetPathFromIDListA" {
                        unsafe { mead_winapi::shell32::SHGetPathFromIDListA(item, output.cast()) as u32 }
                    } else {
                        unsafe {
                            mead_winapi::shell32::SHGetPathFromIDListEx(item, output, capacity, flags) as u32
                        }
                    }
                } else if import.name == "SHGetPathFromIDListA" {
                    unsafe { output.cast::<u8>().write(0) };
                    folders.get(&words[1]).is_some_and(|(_, path)| {
                        (unsafe {
                            mead_winapi::kernel32::WideCharToMultiByte(
                                0, 0, path.as_ptr(), -1, output.cast(), 260, ptr::null(), ptr::null_mut(),
                            )
                        }) != 0
                    }) as u32
                } else {
                    unsafe { output.write_unaligned(0) };
                    folders.get(&words[1]).is_some_and(|(_, path)| {
                        if flags & !2 != 0 || path.len() > capacity as usize {
                            return false;
                        }
                        unsafe { ptr::copy_nonoverlapping(path.as_ptr(), output, path.len()) };
                        true
                    }) as u32
                };
                (if extended { 4 } else { 2 }, result)
            } else if matches!(import.dll.to_ascii_lowercase().as_str(), "ole32.dll" | "combase.dll")
                && import.name == "FreePropVariantArray"
            {
                let status = unsafe {
                    clear_guest_propvariant_array(&self.allocations, words[1], words[2], |method, object| {
                        self.call_guest(method, &[object]).map(|_| ())
                    })
                }?;
                (2, status)
            } else if (import.dll.eq_ignore_ascii_case("ole32.dll") || import.dll.eq_ignore_ascii_case("combase.dll"))
                && matches!(import.name.as_str(), "PropVariantCopy" | "PropVariantClear")
            {
                let copy = import.name == "PropVariantCopy";
                let dest = words[1];
                let source = if copy { words[2] } else { dest };
                let status = unsafe {
                    guest_propvariant_with_callbacks(&self.allocations, dest, source, copy, &mut |method, object| {
                        self.call_guest(method, &[object]).map(|_| ())
                    })
                }?;
                (if copy { 2 } else { 1 }, status)
            } else if import.dll.eq_ignore_ascii_case("ole32.dll") && import.name == "ReleaseStgMedium" {
                unsafe {
                    release_storage_medium(&self.allocations, words[1], |method, object| {
                        self.call_guest(method, &[object]).map(|_| ())
                    })
                }?;
                (1, 0)
            } else if (import.dll.eq_ignore_ascii_case("ole32.dll") || import.dll.eq_ignore_ascii_case("combase.dll")) && import.name == "CoTaskMemFree"
            {
                self.folders.lock().unwrap().remove(&words[1]);
                self.allocations.lock().unwrap().remove(&words[1]);
                (1, 0)
            } else if import.dll.eq_ignore_ascii_case("user32.dll")
                && matches!(
                    import.name.as_str(),
                    "DialogBoxParamW"
                        | "CreateDialogParamW"
                        | "SendMessageW"
                        | "DestroyWindow"
                        | "CallWindowProcW"
                        | "SetWindowLongW"
                )
            {
                use mead_winapi::user32 as u;
                let [first, second, third, fourth, fifth] =
                    [words[1], words[2], words[3], words[4], words[5]];
                match import.name.as_str() {
                    "SendMessageW" if second == 0x449 => {
                        (4, unsafe { self.stream_edit(first, third, fourth) }?)
                    }
                    "SendMessageW"
                        if matches!(second, 0x1100 | 0x1132 | 0x110c | 0x113e) && fourth != 0 =>
                    {
                        (4, unsafe {
                            send_tree_message(first, second, third, fourth)
                        })
                    }
                    "SendMessageW"
                        if matches!(
                            second,
                            0x105f | 0x1060 | 0x1061 | 0x104b | 0x104d | 0x1074 | 0x102b
                        ) && fourth != 0 =>
                    {
                        (4, unsafe {
                            send_list_message(first, second, third, fourth)
                        })
                    }
                    "SendMessageW" => (
                        4,
                        u::SendMessageW(
                            first as usize,
                            second,
                            third as usize,
                            fourth as i32 as isize,
                        ) as u32,
                    ),
                    "DestroyWindow" => (1, u::DestroyWindow(first as usize) as u32),
                    "SetWindowLongW" => {
                        let previous = u::SetWindowLongPtrW(
                            first as usize,
                            second as i32,
                            third as i32 as isize,
                        );
                        let address =
                            if second as i32 == -4 && previous as usize > u32::MAX as usize {
                                self.gates.import(
                                    self.dynamic_offset
                                        + DYNAMIC
                                            .iter()
                                            .position(|(_, name)| *name == "DefWindowProcW")
                                            .unwrap(),
                                )
                            } else {
                                previous as u32
                            };
                        (3, address)
                    }
                    "CallWindowProcW" => (
                        5,
                        u::CallWindowProcW(
                            first as usize,
                            second as usize,
                            third,
                            fourth as usize,
                            fifth as i32 as isize,
                        ) as u32,
                    ),
                    "DialogBoxParamW" => (5, unsafe {
                        u::DialogBoxParamW(
                            first as usize,
                            second as *const u16,
                            third as usize,
                            fourth as usize,
                            fifth as i32 as isize,
                        )
                    } as u32),
                    _ => (5, unsafe {
                        u::CreateDialogParamW(
                            first as usize,
                            second as *const u16,
                            third as usize,
                            fourth as usize,
                            fifth as i32 as isize,
                        )
                    } as u32),
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "EnumSystemGeoID" {
                let result = if words[3] == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else {
                    match k::enum_geo_id(words[1], words[2] as i32) {
                        Ok(id) => {
                            if let Some(id) = id {
                                self.call_guest(words[3], &[id as u32])?;
                            }
                            1
                        }
                        Err(error) => { mead_rt::set_guest_last_error(error); 0 }
                    }
                };
                (3, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "EnumSystemGeoNames" {
                let result = if words[2] == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else {
                    match k::enum_geo_name(words[1]) {
                        Ok(Some(name)) => self.enum_nls_names(words[2], [name.to_owned()], true, &[words[3]])?,
                        Ok(None) => 1,
                        Err(error) => { mead_rt::set_guest_last_error(error); 0 }
                    }
                };
                (3, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "EnumUILanguagesA" | "EnumUILanguagesW")
            {
                let result = if words[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else if let Some(name) = k::enum_ui_language_name(words[2]) {
                    self.enum_nls_names(words[1], [name.to_owned()], import.name.ends_with('W'), &[words[3]])?
                } else {
                    0
                };
                (3, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "EnumSystemLocalesA" | "EnumSystemLocalesW" | "EnumSystemLocalesEx")
            {
                if import.name == "EnumSystemLocalesEx" {
                    let result = if words[1] == 0 || words[4] != 0 {
                        mead_rt::set_guest_last_error(87);
                        0
                    } else {
                        match k::enum_system_locale_name(words[2]) {
                            Ok(Some((name, flags))) => self.enum_nls_names(
                                words[1], [name.to_owned()], true, &[flags, words[3]],
                            )?,
                            Ok(None) => 1,
                            Err(error) => { mead_rt::set_guest_last_error(error); 0 }
                        }
                    };
                    (4, result)
                } else {
                    let result = if words[1] == 0 {
                        mead_rt::set_guest_last_error(87);
                        0
                    } else if let Some(names) = k::enum_system_lcid_names(words[2]) {
                        self.enum_nls_names(words[1], names, import.name.ends_with('W'), &[])?
                    } else {
                        0
                    };
                    (2, result)
                }
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll")
                && matches!(import.name.as_str(), "EnumSystemCodePagesA" | "EnumSystemCodePagesW")
            {
                let result = self.enum_code_pages(words[1], words[2], import.name.ends_with('W'))?;
                (2, result)
            } else if import.dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "SetConsoleCtrlHandler" {
                let address = words[1];
                let runtime = Arc::downgrade(self);
                let result = k::register_console_control_callback(address as usize, words[2] != 0, move |event| {
                    runtime.upgrade().is_some_and(|runtime| {
                        runtime.call_guest(address, &[event]).is_ok_and(|result| result != 0)
                    })
                });
                (2, result as u32)
            } else if import.dll.eq_ignore_ascii_case("propsys.dll") && import.name == "PSCreateMemoryPropertyStore" {
                (2, unsafe { shell_item::memory_property_store(self, words[1], words[2]) })
            } else if ["msxml3.dll", "msxml6.dll"].iter().any(|dll| import.dll.eq_ignore_ascii_case(dll))
                && matches!(import.name.as_str(), "DllGetClassObject" | "DllCanUnloadNow")
            {
                if import.name == "DllCanUnloadNow" {
                    (0, msxml::dll_can_unload_now(self))
                } else {
                    (3, unsafe { msxml::dll_get_class_object(self, &import.dll, words[1], words[2], words[3]) })
                }
            } else if import.dll.eq_ignore_ascii_case("propsys.dll") && import.name == "DllGetClassObject" {
                (3, unsafe { shell_item::propsys_class_object(self, words[1], words[2], words[3]) })
            } else if import.dll.eq_ignore_ascii_case("propsys.dll") && import.name == "DllCanUnloadNow" {
                (0, mead_winapi::ole::propsys_can_unload_now() as u32)
            } else if import.dll.eq_ignore_ascii_case("propsys.dll") && import.name == "PSGetPropertySystem" {
                (2, unsafe { shell_item::property_system(self, words[1], words[2]) })
            } else if import.dll.eq_ignore_ascii_case("propsys.dll")
                && matches!(import.name.as_str(), "PSGetPropertyDescription" | "PSGetPropertyDescriptionByName"
                    | "PSGetPropertyDescriptionListFromString" | "PSEnumeratePropertyDescriptions")
            {
                (3, unsafe { shell_item::describe_property(self, &import.name, &words[1..]) })
            } else if import.dll.eq_ignore_ascii_case("propsys.dll")
                && import.name == "PropVariantToDoubleWithDefault"
            {
                let default = f64::from_bits(u64::from(words[2]) | (u64::from(words[3]) << 32));
                let result = unsafe {
                    mead_winapi::ole::propvariant_double_with_default(words[1] as *const u8, default, true)
                };
                registers.set_float_result(result);
                (3, 0)
            } else if import.dll.eq_ignore_ascii_case("propsys.dll")
                && matches!(import.name.as_str(), "PropVariantToInt64WithDefault" | "PropVariantToUInt64WithDefault")
            {
                let variant = words[1] as *const u8;
                let default = u64::from(words[2]) | (u64::from(words[3]) << 32);
                let value = unsafe {
                    if import.name == "PropVariantToInt64WithDefault" {
                        mead_winapi::ole::propvariant_integer_with_default(variant, default as i64, true) as u64
                    } else {
                        mead_winapi::ole::propvariant_integer_with_default(variant, default, true)
                    }
                };
                registers.dx = (value >> 32) as u32;
                (3, value as u32)
            } else {
                unsafe {
                    dispatch(
                        import,
                        &words[1..],
                        self.base,
                        self.command_line,
                        &self.allocations,
                    )
                }
                .ok_or_else(unsupported)?
            };
            if let Some(error) = self.error.lock().unwrap().take() {
                return Err(error);
            }
            registers.ip = words[0];
            registers.sp += (count + 1) * 4;
            registers.ax = value;
        }
        Ok(registers.ax)
    }
}

unsafe fn continue_x86_context(registers: &mut Registers, context: u32) -> Result<(), u32> {
    if context == 0 {
        return Err(0xc000_0005);
    }
    let state = unsafe { (context as *const [u32; 179]).read_unaligned() };
    const CONTROL_INTEGER: u32 = 0x0001_0003;
    if state[0] & CONTROL_INTEGER != CONTROL_INTEGER || state[46] == 0 || state[49] == 0 {
        return Err(0xc000_000d);
    }
    registers.restore_exception_context(&state);
    Ok(())
}

fn stack_words(sp: u32, start: u32, end: u32) -> io::Result<[u32; 17]> {
    if sp < start || sp.checked_add(68).is_none_or(|limit| limit > end) {
        return Err(io::Error::other("invalid x86 import stack"));
    }
    Ok(unsafe { (sp as *const [u32; 17]).read_unaligned() })
}

/// Follow the PE32 EBP chain without treating unrelated stack words as return addresses.
unsafe fn capture_x86_backtrace(
    mut pc: u32, mut frame: u32, stack: std::ops::Range<u32>,
    [skip, limit, output, hash]: [u32; 4],
) -> u32 {
    let mut captured = 0;
    let mut sum = 0u32;
    let limit = limit.min(u16::MAX.into());
    if limit != 0 && output != 0 && output.checked_add(limit * 4).is_some() {
        for index in 0..skip.saturating_add(limit) {
            if pc == 0 {
                break;
            }
            if index >= skip {
                unsafe { ((output + captured * 4) as *mut u32).write_unaligned(pc) };
                sum = sum.wrapping_add(pc);
                captured += 1;
                if captured == limit {
                    break;
                }
            }
            if frame % 4 != 0 || frame < stack.start || frame.checked_add(8).is_none_or(|end| end > stack.end) {
                break;
            }
            let [parent, return_pc] = unsafe { (frame as *const [u32; 2]).read_unaligned() };
            pc = return_pc;
            frame = if parent > frame { parent } else { 0 };
        }
    }
    if hash != 0 {
        unsafe { (hash as *mut u32).write_unaligned(sum) };
    }
    captured
}

#[test]
fn x86_stack_backtrace_skips_frames_and_stops_at_a_cyclic_chain() {
    let mut memory = ExecutableMapping::allocate_x86(4096, 0).unwrap();
    let base = memory.base() as u32;
    let output = base + 128;
    let hash = base + 160;
    unsafe {
        let data = memory.as_mut_ptr().cast::<u32>();
        data.cast::<[u32; 4]>().write([base + 8, 0x4020, base + 8, 0x4030]);
        (output as *mut [u32; 3]).write_unaligned([0, 0, u32::MAX]);
        assert_eq!(capture_x86_backtrace(0x4010, base, base..base + 16, [1, 4, output, hash]), 2);
        assert_eq!((output as *const [u32; 3]).read_unaligned(), [0x4020, 0x4030, u32::MAX]);
        assert_eq!((hash as *const u32).read_unaligned(), 0x8050);
    }
}

fn low_command_line() -> io::Result<(ExecutableMapping, [u32; 2])> {
    let line = unsafe {
        let source = k::GetCommandLineW();
        let mut n = 0;
        while source.add(n).read() != 0 {
            n += 1;
        }
        std::slice::from_raw_parts(source, n + 1)
    };
    let ansi = unsafe { CStr::from_ptr(k::GetCommandLineA().cast()) }.to_bytes_with_nul();
    let wide_bytes = std::mem::size_of_val(line);
    if wide_bytes > u16::MAX as usize {
        return Err(io::Error::other("x86 guest command line exceeds UNICODE_STRING capacity"));
    }
    let mut mapping = ExecutableMapping::allocate_x86(wide_bytes + ansi.len(), 0)?;
    unsafe {
        ptr::copy_nonoverlapping(line.as_ptr(), mapping.as_mut_ptr().cast(), line.len());
        ptr::copy_nonoverlapping(ansi.as_ptr(), mapping.as_mut_ptr().add(wide_bytes), ansi.len());
    }
    let base = mapping.base() as u32;
    Ok((mapping, [base, base + wide_bytes as u32]))
}

#[derive(Default)]
struct Allocations {
    task_allocator: Option<ExecutableMapping>,
    blocks: HashMap<u32, Allocation>,
    private_heaps: HashMap<u32, usize>,
    next_heap: u32,
}

const X86_PROCESS_HEAP: u32 = mead_winapi::kernel32::PROCESS_HEAP as u32;

struct Allocation {
    mapping: ExecutableMapping,
    requested: usize,
    environment_snapshot_wide: Option<bool>,
    heap: u32,
    safearray_data: Option<u32>,
}

impl Allocations {
    fn range_for(&self, address: u32, size: u32) -> bool {
        self.blocks.iter().any(|(&base, allocation)| {
            address
                .checked_sub(base)
                .and_then(|offset| offset.checked_add(size))
                .is_some_and(|end| end as usize <= allocation.mapping.size())
        })
    }

    fn insert(&mut self, address: u32, mapping: ExecutableMapping, requested: usize) {
        self.insert_heap(address, mapping, requested, X86_PROCESS_HEAP);
    }

    fn insert_heap(&mut self, address: u32, mapping: ExecutableMapping, requested: usize, heap: u32) {
        self.blocks.insert(address, Allocation { mapping, requested, environment_snapshot_wide: None, heap, safearray_data: None });
    }

    fn remove(&mut self, address: &u32) -> Option<Allocation> {
        self.remove_heap(X86_PROCESS_HEAP, *address)
    }

    fn remove_heap(&mut self, heap: u32, address: u32) -> Option<Allocation> {
        self.get_heap(heap, address)?;
        self.blocks.remove(&address)
    }

    fn get(&self, address: &u32) -> Option<&Allocation> {
        self.get_heap(X86_PROCESS_HEAP, *address)
    }

    fn get_heap(&self, heap: u32, address: u32) -> Option<&Allocation> {
        self.blocks.get(&address).filter(|allocation| allocation.heap == heap)
    }

    fn contains_key(&self, address: &u32) -> bool {
        self.get(address).is_some()
    }

    fn validate_heap(&self, heap: u32, address: u32) -> bool {
        if address == 0 {
            heap == X86_PROCESS_HEAP || self.private_heaps.contains_key(&heap)
        } else {
            self.get_heap(heap, address).is_some()
        }
    }

    unsafe fn list_heaps(&self, capacity: u32, output: *mut u32) -> u32 {
        if capacity != 0 && output.is_null() {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let handles = std::iter::once(X86_PROCESS_HEAP).chain(self.private_heaps.keys().copied());
        for (index, handle) in handles.take(capacity as usize).enumerate() {
            unsafe { output.add(index).write_unaligned(handle) };
        }
        self.private_heaps.len() as u32 + 1
    }

    fn create_heap(&mut self, options: u32, initial: usize, maximum: usize) -> u32 {
        if options & !(0x1 | 0x4 | 0x40000) != 0 || (maximum != 0 && initial > maximum) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let Some(handle) = mead_winapi::kernel32::private_heap_handle(self.next_heap as usize) else {
            mead_rt::set_guest_last_error(8);
            return 0;
        };
        self.next_heap += 1;
        self.private_heaps.insert(handle as u32, maximum);
        handle as u32
    }

    fn destroy_heap(&mut self, heap: u32) -> bool {
        if self.private_heaps.remove(&heap).is_none() {
            mead_rt::set_guest_last_error(6);
            return false;
        }
        self.blocks.retain(|_, allocation| allocation.heap != heap);
        true
    }

    fn heap_can_resize(&self, heap: u32, old_size: usize, size: usize) -> bool {
        if heap == X86_PROCESS_HEAP {
            return true;
        }
        let Some(&limit) = self.private_heaps.get(&heap) else {
            mead_rt::set_guest_last_error(6);
            return false;
        };
        if limit == 0 {
            return true;
        }
        let used: usize = self.blocks.values().filter(|block| block.heap == heap)
            .map(|block| block.requested.max(1)).sum();
        if size.max(1) > limit - (used - old_size) {
            mead_rt::set_guest_last_error(8);
            return false;
        }
        true
    }

    fn allocate_heap(&mut self, heap: u32, size: usize) -> u32 {
        if !self.heap_can_resize(heap, 0, size) {
            return 0;
        }
        let Ok(mapping) = ExecutableMapping::allocate_x86(size, 0) else {
            mead_rt::set_guest_last_error(8);
            return 0;
        };
        let address = mapping.base() as u32;
        self.insert_heap(address, mapping, size, heap);
        address
    }
}

fn low_allocate(allocations: &Mutex<Allocations>, size: usize) -> u32 {
    ExecutableMapping::allocate_x86(size, 0)
        .ok()
        .map_or(0, |mapping| {
            let address = mapping.base() as u32;
            allocations.lock().unwrap().insert(address, mapping, size);
            address
        })
}

unsafe fn allocate_unicode_string32(
    allocations: &Mutex<Allocations>, descriptor: u32, text: &str,
) -> Option<u32> {
    if descriptor == 0 {
        return None;
    }
    let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let maximum_length = u16::try_from(units.len().checked_mul(2)?).ok()?;
    let buffer = low_allocate(allocations, usize::from(maximum_length));
    if buffer == 0 {
        return None;
    }
    let lengths = u32::from(maximum_length - 2) | (u32::from(maximum_length) << 16);
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len());
        (descriptor as *mut [u32; 2]).write_unaligned([lengths, buffer]);
    }
    Some(buffer)
}

#[cfg(test)]
#[test]
fn x86_ntdll_unicode_strings_use_guest_heap_and_pe32_layout() {
    let allocations = Mutex::new(Allocations::default());
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let scratch = low_allocate(&allocations, 128);
    assert_ne!(scratch, 0);
    let descriptor = scratch as *mut [u32; 2];
    let input = scratch + 32;
    unsafe { std::ptr::copy_nonoverlapping(c"sample".as_ptr(), input as *mut i8, 7) };
    assert_eq!(call("RtlCreateUnicodeStringFromAsciiz", &[scratch, input]), (2, 1));
    let [lengths, buffer] = unsafe { descriptor.read() };
    assert_eq!(lengths, 0x000e_000c);
    assert_eq!(unsafe { mead_rt::wide_to_string(buffer as *const u16) }.as_deref(), Some("sample"));
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));
    assert_eq!(unsafe { descriptor.read() }, [0; 2]);
    assert!(!allocations.lock().unwrap().contains_key(&buffer));

    unsafe {
        (scratch as *mut [u32; 2]).write([0x0004_0004, scratch + 64]);
        ((scratch + 16) as *mut [u32; 2]).write([0x0006_0006, scratch + 72]);
        ((scratch + 64) as *mut [u16; 2]).write([0xe9, 0]);
        ((scratch + 72) as *mut [u16; 3]).write([0xc9, 0, 88]);
    }
    assert_eq!(call("RtlPrefixUnicodeString", &[scratch, scratch + 16, 1]), (3, 1));
    assert_eq!(call("RtlPrefixUnicodeString", &[scratch, scratch + 16, 0]), (3, 0));
    assert_eq!(call("RtlEqualUnicodeString", &[scratch, scratch + 16, 1]), (3, 0));
    assert_eq!(call("RtlCompareUnicodeString", &[scratch, scratch + 16, 1]), (3, u32::MAX));
    assert_eq!(call("RtlCompareUnicodeStrings", &[scratch + 64, 2, scratch + 72, 2, 1]), (5, 0));
    assert_eq!(call("RtlValidateUnicodeString", &[0, scratch]), (2, 0));
    assert_eq!(call("RtlValidateUnicodeString", &[0, 0]), (2, 0));
    assert_eq!(call("RtlValidateUnicodeString", &[1, scratch]), (2, 0xc000_000d));
    let bad = scratch + 96;
    for descriptor in [[0x0004_0003, input], [0x0005_0004, input], [0x0002_0004, input], [0x0002_0000, 0]] {
        unsafe { (bad as *mut [u32; 2]).write(descriptor) };
        assert_eq!(call("RtlValidateUnicodeString", &[0, bad]), (2, 0xc000_000d));
    }
    let position = scratch + 24;
    let find = |flags| call("RtlFindCharInUnicodeString", &[flags, scratch + 16, scratch, position]);
    assert_eq!(find(4), (4, 0));
    assert_eq!(unsafe { (position as *const u16).read() }, 2);
    assert_eq!(find(5), (4, 0));
    assert_eq!(unsafe { (position as *const u16).read() }, 2);
    assert_eq!(find(7), (4, 0));
    assert_eq!(unsafe { (position as *const u16).read() }, 4);
    assert_eq!(find(8), (4, 0xc000_000d));
    assert_eq!(unsafe { (position as *const u16).read() }, 0);
    let hash = scratch + 8;
    assert_eq!(call("RtlHashUnicodeString", &[scratch, 1, 0, hash]), (4, 0));
    assert_eq!(unsafe { (hash as *const u32).read() }, 0xc9 * 65_599);
    assert_eq!(call("RtlHashUnicodeString", &[scratch, 1, 2, hash]), (4, 0xc000_000d));
    assert_eq!(unsafe { (hash as *const u32).read() }, 0xc9 * 65_599);
    assert_eq!(call("RtlUpcaseUnicodeChar", &[0xe9]), (1, 0xc9));
    assert_eq!(call("RtlDowncaseUnicodeChar", &[0xc9]), (1, 0xe9));

    unsafe { (input as *mut [u16; 3]).write([65, 66, 0]) };
    assert_eq!(call("RtlInitUnicodeString", &[scratch, input]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0x0006_0004, input]);
    let long = low_allocate(&allocations, 65_536);
    assert_ne!(long, 0);
    unsafe { (long as *mut u8).write_bytes(1, 65_534) };
    assert_eq!(call("RtlInitAnsiStringEx", &[scratch, long]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0xffff_fffe, long]);
    unsafe { (long as *mut u8).add(65_534).write(1) };
    assert_eq!(call("RtlInitAnsiStringEx", &[scratch, long]), (2, 0xc000_0106));
    assert_eq!(unsafe { descriptor.read() }, [0xffff_fffe, long]);
    unsafe { (long as *mut u8).add(65_534).write(0) };
    assert_eq!(call("RtlInitAnsiString", &[scratch, 0]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0, 0]);
    assert_eq!(call("RtlInitString", &[scratch, input]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0x0002_0001, input]);
    let other = scratch + 16;
    unsafe {
        (input as *mut [u8; 3]).write([b'a', 0, b'B']);
        descriptor.write([0x0003_0003, input]);
        (long as *mut [u8; 3]).write([b'A', 0, b'C']);
        (other as *mut [u32; 2]).write([0x0003_0003, long]);
    }
    assert_eq!(call("RtlCompareString", &[scratch, other, 1]), (3, u32::MAX));
    assert_eq!(call("RtlEqualString", &[scratch, other, 1]), (3, 0));
    unsafe { (other as *mut u16).write(2) };
    assert_eq!(call("RtlPrefixString", &[other, scratch, 1]), (3, 1));
    assert_eq!(call("RtlPrefixString", &[other, scratch, 0]), (3, 0));
    assert_eq!(call("RtlUpperChar", &[b'a' as u32]), (1, b'A' as u32));
    unsafe { (other as *mut [u32; 2]).write([0x0002_0000, long]) };
    assert_eq!(call("RtlCopyString", &[other, scratch]), (2, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0002_0002);
    assert_eq!(unsafe { (long as *const [u8; 3]).read() }, [b'a', 0, b'C']);
    assert_eq!(call("RtlUpperString", &[other, scratch]), (2, 0));
    assert_eq!(unsafe { (long as *const [u8; 3]).read() }, [b'A', 0, b'C']);
    assert_eq!(call("RtlCopyString", &[other, 0]), (2, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0002_0000);
    unsafe { (other as *mut [u32; 2]).write([0x0004_0000, long]) };
    assert_eq!(call("RtlAppendStringToString", &[other, scratch]), (2, 0));
    assert_eq!(call("RtlAppendStringToString", &[other, scratch]), (2, 0xc000_0023));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0004_0003);
    assert_eq!(call("RtlAppendAsciizToString", &[other, input]), (2, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0004_0004);
    assert_eq!(unsafe { (long as *const [u8; 5]).read() }, [b'a', 0, b'B', b'a', 1]);
    assert_eq!(call("RtlAppendAsciizToString", &[other, 0]), (2, 0));
    unsafe {
        (long as *mut [u8; 5]).write([0xf0, 0x9f, 0x98, 0x80, 0]);
        (other as *mut [u32; 2]).write([0x0005_0005, long]);
        (input as *mut [u16; 3]).write([0xd83d, 0xde00, 0]);
        descriptor.write([0x0006_0006, input]);
    }
    assert_eq!(call("RtlxOemStringToUnicodeSize", &[other]), (1, 8));
    assert_eq!(call("RtlUnicodeStringToAnsiSize", &[scratch]), (1, 6));
    unsafe { descriptor.write([0x00060000, input]) };
    assert_eq!(call("RtlOemStringToUnicodeString", &[scratch, other, 0]), (3, 0x8000_0005));
    assert_eq!(unsafe { descriptor.read() }, [0x00060006, input]);
    assert_eq!(call("RtlAnsiStringToUnicodeString", &[scratch, other, 1]), (3, 0));
    let [lengths, owned] = unsafe { descriptor.read() };
    assert_eq!(lengths, 0x00080006);
    assert_eq!(unsafe { (owned as *const [u16; 4]).read() }, [0xd83d, 0xde00, 0, 0]);
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&owned));
    assert_eq!(call("RtlMultiByteToUnicodeSize", &[other, long, 5]), (3, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 6);
    assert_eq!(call("RtlUnicodeToMultiByteSize", &[other, input, 6]), (3, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 5);
    let converted = long + 16;
    assert_eq!(call("RtlOemToUnicodeN", &[converted, 3, other, long, 5]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 2);
    assert_eq!(unsafe { (converted as *const u16).read() }, 0xd83d);
    assert_eq!(call("RtlMultiByteToUnicodeN", &[converted, 6, other, long, 5]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 6);
    assert_eq!(unsafe { (converted as *const [u16; 3]).read() }, [0xd83d, 0xde00, 0]);
    assert_eq!(call("RtlUnicodeToOemN", &[converted, 3, other, input, 6]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0);
    assert_eq!(call("RtlUnicodeToMultiByteN", &[converted, 5, other, input, 6]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 5);
    assert_eq!(unsafe { (converted as *const [u8; 5]).read() }, [0xf0, 0x9f, 0x98, 0x80, 0]);
    assert_eq!(call("RtlUTF8ToUnicodeN", &[0, 0, other, long, 5]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 6);
    assert_eq!(call("RtlUTF8ToUnicodeN", &[converted, 2, other, long, 5]), (5, 0xc000_0023));
    assert_eq!(unsafe { (other as *const u32).read() }, 2);
    assert_eq!(call("RtlUnicodeToUTF8N", &[converted, 5, other, input, 5]), (5, 0xc000_00f3));
    assert_eq!(call("RtlUnicodeToUTF8N", &[0, 0, other, input, 5]), (5, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 4);
    unsafe { (long as *mut u8).write(0xff) };
    assert_eq!(call("RtlUTF8ToUnicodeN", &[converted, 2, other, long, 1]), (5, 0x107));
    assert_eq!(unsafe { (converted as *const u16).read() }, 0xfffd);
    unsafe {
        descriptor.write([0x0006_0006, input]);
        (other as *mut [u32; 2]).write([0x0004_0000, converted]);
    }
    assert_eq!(call("RtlUnicodeStringToOemString", &[other, scratch, 0]), (3, 0x8000_0005));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0004_0000);
    assert_eq!(unsafe { (converted as *const u8).read() }, 0);
    assert_eq!(call("RtlUnicodeStringToAnsiString", &[other, scratch, 1]), (3, 0));
    let [lengths, owned] = unsafe { (other as *const [u32; 2]).read() };
    assert_eq!(lengths, 0x0006_0005);
    assert_eq!(unsafe { (owned as *const [u8; 6]).read() }, [0xf0, 0x9f, 0x98, 0x80, 0, 0]);
    assert_eq!(call("RtlFreeAnsiString", &[other]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&owned));
    unsafe {
        (input as *mut [u16; 3]).write([0x0131, 0x00e9, 0]);
        (other as *mut [u32; 2]).write([0x0005_0000, converted]);
    }
    assert_eq!(call("RtlUpcaseUnicodeStringToOemString", &[other, scratch, 0]), (3, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0005_0004);
    assert_eq!(unsafe { (converted as *const [u8; 5]).read() }, [b'I', 0xc3, 0x89, 0, 0]);
    unsafe {
        descriptor.write([0x0006_0004, input]);
        (other as *mut [u32; 2]).write([0x0004_0000, converted]);
        (converted as *mut [u8; 5]).write([0xcc; 5]);
    }
    assert_eq!(call("RtlUpcaseUnicodeStringToCountedOemString", &[other, scratch, 0]), (3, 0));
    assert_eq!(unsafe { (other as *const u32).read() }, 0x0004_0003);
    assert_eq!(unsafe { (converted as *const [u8; 5]).read() }, [b'I', 0xc3, 0x89, 0xcc, 0xcc]);
    assert_eq!(call("RtlUnicodeStringToCountedOemString", &[other, scratch, 1]), (3, 0));
    let [lengths, owned] = unsafe { (other as *const [u32; 2]).read() };
    assert_eq!(lengths, 0x0004_0004);
    assert_eq!(unsafe { (owned as *const [u8; 4]).read() }, [0xc4, 0xb1, 0xc3, 0xa9]);
    assert_eq!(call("RtlFreeOemString", &[other]), (1, 0));
    unsafe {
        (converted as *mut [u16; 2]).write([b'I' as u16, 0x00c9]);
        (other as *mut [u32; 2]).write([0x0004_0004, converted]);
    }
    let text_flags = other + 8;
    unsafe {
        (text_flags as *mut u32).write(8);
        (long as *mut [u8; 4]).write([0xff, 0xfe, b'A', 0]);
    }
    assert_eq!(call("RtlIsTextUnicode", &[long, 4, text_flags]), (3, 1));
    assert_eq!(unsafe { (text_flags as *const u32).read() }, 8);
    unsafe {
        (long as *mut [u8; 5]).write([0xc3, 0xa9, 0xe2, 0x82, b'!']);
        (text_flags as *mut u32).write(long);
    }
    assert_eq!(call("RtlAnsiCharToUnicodeChar", &[text_flags]), (1, 0xe9));
    assert_eq!(call("RtlAnsiCharToUnicodeChar", &[text_flags]), (1, 0xfffd));
    assert_eq!(unsafe { (text_flags as *const u32).read() }, long + 4);
    assert_eq!(call("RtlAnsiCharToUnicodeChar", &[text_flags]), (1, u32::from(b'!')));
    assert_eq!(call("RtlEqualComputerName", &[scratch, other]), (2, 1));
    unsafe { (converted as *mut u16).write(b'J' as u16) };
    assert_eq!(call("RtlEqualDomainName", &[scratch, other]), (2, 0));
    assert_eq!(call("RtlUpcaseUnicodeToOemN", &[converted, 2, other, input, 4]), (5, 0xc000_0023));
    assert_eq!(unsafe { (other as *const u32).read() }, 1);
    unsafe { (long as *mut u8).write_bytes(1, 65_534) };
    for name in ["RtlFreeAnsiString", "RtlFreeOemString"] {
        let buffer = low_allocate(&allocations, 4);
        assert_ne!(buffer, 0);
        unsafe { (other as *mut [u32; 2]).write([0x0004_0003, buffer]) };
        assert_eq!(call(name, &[other]), (1, 0));
        assert_eq!(unsafe { (other as *const [u32; 2]).read() }, [0, 0]);
        assert!(!allocations.lock().unwrap().contains_key(&buffer));
    }
    unsafe { (input as *mut [u16; 3]).write([65, 66, 0]) };
    assert_eq!(call("RtlInitUnicodeString", &[scratch, input]), (2, 0));
    assert_eq!(call("RtlInitUnicodeStringEx", &[scratch, long]), (2, 0xc000_0106));
    assert_eq!(unsafe { descriptor.read() }, [0x0006_0004, input]);
    assert_eq!(call("RtlInitUnicodeString", &[scratch, long]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0xfffe_fffc, long]);
    assert_eq!(call("RtlInitUnicodeStringEx", &[scratch, 0]), (2, 0));
    assert_eq!(unsafe { descriptor.read() }, [0, 0]);

    assert_eq!(call("RtlInitUnicodeString", &[scratch + 16, input]), (2, 0));
    assert_eq!(call("RtlDuplicateUnicodeString", &[1, scratch + 16, scratch]), (3, 0));
    let [lengths, duplicate] = unsafe { descriptor.read() };
    assert_eq!(lengths, 0x0006_0004);
    assert_ne!(duplicate, input);
    assert_eq!(unsafe { (duplicate as *const [u16; 3]).read() }, [65, 66, 0]);
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&duplicate));
    assert_eq!(call("RtlDuplicateUnicodeString", &[2, scratch + 16, scratch]), (3, 0xc000_000d));
    assert_eq!(call("RtlDuplicateUnicodeString", &[3, scratch, scratch + 16]), (3, 0));
    let [empty_lengths, empty] = unsafe { ((scratch + 16) as *const [u32; 2]).read() };
    assert_eq!(empty_lengths, 0x0002_0000);
    assert_eq!(unsafe { (empty as *const u16).read() }, 0);
    assert_eq!(call("RtlFreeUnicodeString", &[scratch + 16]), (1, 0));

    assert_eq!(call("RtlCreateUnicodeString", &[scratch, input]), (2, 1));
    let [created_lengths, created] = unsafe { descriptor.read() };
    assert_eq!(created_lengths, 0x0006_0004);
    assert_ne!(created, input);
    assert_eq!(call("RtlEraseUnicodeString", &[scratch]), (1, 0));
    assert_eq!(unsafe { descriptor.read() }, [0x0006_0000, created]);
    assert_eq!(unsafe { (created as *const [u16; 3]).read() }, [0; 3]);
    assert_eq!(unsafe { (input as *const [u16; 3]).read() }, [65, 66, 0]);
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));

    assert_eq!(call("RtlInitUnicodeString", &[scratch + 16, input]), (2, 0));
    assert_eq!(call("RtlDowncaseUnicodeString", &[scratch, scratch + 16, 1]), (3, 0));
    let [case_lengths, converted] = unsafe { descriptor.read() };
    assert_eq!(case_lengths, 0x0004_0004);
    assert_eq!(unsafe { (converted as *const [u16; 2]).read() }, [97, 98]);
    assert_eq!(call("RtlUpcaseUnicodeString", &[scratch, scratch, 0]), (3, 0));
    assert_eq!(unsafe { (converted as *const [u16; 2]).read() }, [65, 66]);
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));
    assert_eq!(call("RtlUpcaseUnicodeString", &[scratch, scratch + 16, 0]), (3, 0x8000_0005));

    let destination = scratch + 80;
    unsafe {
        descriptor.write([0x0008_0000, destination]);
        ((scratch + 16) as *mut [u32; 2]).write([0x0004_0004, input]);
    }
    assert_eq!(call("RtlCopyUnicodeString", &[scratch, scratch + 16]), (2, 0));
    assert_eq!(unsafe { (destination as *const [u16; 3]).read() }, [65, 66, 0]);
    assert_eq!(call("RtlAppendUnicodeStringToString", &[scratch, scratch + 16]), (2, 0));
    assert_eq!(unsafe { (destination as *const [u16; 4]).read() }, [65, 66, 65, 66]);
    assert_eq!(call("RtlAppendUnicodeToString", &[scratch, input]), (2, 0xc000_0023));
    assert_eq!(unsafe { descriptor.read() }, [0x0008_0008, destination]);
    assert_eq!(call("RtlCopyUnicodeString", &[scratch, 0]), (2, 0));
    assert_eq!(call("RtlAppendUnicodeToString", &[scratch, input]), (2, 0));
    assert_eq!(unsafe { (destination as *const [u16; 3]).read() }, [65, 66, 0]);

    let number = scratch + 24;
    assert_eq!(call("RtlIntegerToUnicodeString", &[0xab, 16, scratch]), (3, 0));
    assert_eq!(unsafe { (destination as *const [u16; 3]).read() }, [65, 66, 0]);
    assert_eq!(call("RtlUnicodeStringToInteger", &[scratch, 16, number]), (3, 0));
    assert_eq!(unsafe { (number as *const u32).read() }, 0xab);
    assert_eq!(call("RtlIntegerToUnicodeString", &[0xaaaa, 16, scratch]), (3, 0x8000_0005));
    assert_eq!(unsafe { descriptor.read() }, [0x0008_0008, destination]);
    assert_eq!(unsafe { (destination as *const [u16; 3]).read() }, [65, 66, 0]);
    unsafe { (input as *mut [u16; 7]).write([32, 45, 48, 120, 70, 33, 0]) };
    assert_eq!(call("RtlInitUnicodeString", &[scratch, input]), (2, 0));
    assert_eq!(call("RtlUnicodeStringToInteger", &[scratch, 0, number]), (3, 0));
    assert_eq!(unsafe { (number as *const u32).read() }, (-15i32) as u32);

    let digits = low_allocate(&allocations, 130);
    assert_ne!(digits, 0);
    unsafe { descriptor.write([130 << 16, digits]) };
    assert_eq!(call("RtlInt64ToUnicodeString", &[u32::MAX, u32::MAX, 2, scratch]), (4, 0));
    assert_eq!(unsafe { descriptor.read() }, [(130 << 16) | 128, digits]);
    assert_eq!(unsafe { mead_rt::wide_to_string(digits as *const u16) }.unwrap(), "1".repeat(64));
    assert_eq!(call("RtlInt64ToUnicodeString", &[0, 1, 16, scratch]), (4, 0));
    assert_eq!(unsafe { mead_rt::wide_to_string(digits as *const u16) }.as_deref(), Some("100000000"));

    unsafe { (number as *mut u64).write_unaligned(0x1_0000_0000) };
    unsafe { (digits as *mut u8).write_bytes(0xcc, 16) };
    assert_eq!(call("RtlIntegerToChar", &[0xab, 16, 1, digits]), (4, 0x8000_0005));
    assert_eq!(unsafe { (digits as *const u8).read() }, 0xcc);
    assert_eq!(call("RtlIntegerToChar", &[0xab, 16, 2, digits]), (4, 0));
    assert_eq!(unsafe { (digits as *const [u8; 3]).read() }, [b'A', b'B', 0xcc]);
    assert_eq!(call("RtlLargeIntegerToChar", &[number, 16, 10, digits]), (4, 0));
    assert_eq!(unsafe { (digits as *const [u8; 10]).read() }, *b"100000000\0");

    let signed = b" -0x10z\0";
    unsafe { ptr::copy_nonoverlapping(signed.as_ptr(), digits as *mut u8, signed.len()) };
    assert_eq!(call("RtlCharToInteger", &[digits, 0, number]), (3, 0));
    assert_eq!(unsafe { (number as *const u32).read() }, (-16i32) as u32);
    assert_eq!(call("RtlCharToInteger", &[digits, 3, number]), (3, 0xc000_000d));
    assert_eq!(unsafe { (number as *const u32).read() }, (-16i32) as u32);
    assert_eq!(call("RtlCharToInteger", &[digits, 0, 0]), (3, 0xc000_0005));

    let guid = scratch + 96;
    let parsed = scratch + 112;
    let bytes = [0x78u8, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8];
    unsafe { (guid as *mut [u8; 16]).write(bytes) };
    assert_eq!(call("RtlStringFromGUID", &[guid, scratch]), (2, 0));
    let [guid_lengths, guid_string] = unsafe { descriptor.read() };
    assert_eq!(guid_lengths, 0x004e_004c);
    assert_eq!(unsafe { mead_rt::wide_to_string(guid_string as *const u16) }.as_deref(),
        Some("{12345678-9ABC-DEF0-0102-030405060708}"));
    assert_eq!(call("RtlGUIDFromString", &[scratch, parsed]), (2, 0));
    assert_eq!(unsafe { (parsed as *const [u8; 16]).read() }, bytes);
    unsafe { (scratch as *mut u16).write(74) };
    assert_eq!(call("RtlGUIDFromString", &[scratch, parsed]), (2, 0xc000_000d));
    assert_eq!(call("RtlFreeUnicodeString", &[scratch]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&guid_string));

    for (index, unit) in r"C:\dir\file.txt".encode_utf16().chain([0]).enumerate() {
        unsafe { (input as *mut u16).add(index).write(unit) };
    }
    let file_part = scratch + 8;
    assert_eq!(call("RtlDosPathNameToNtPathName_U", &[input, scratch, file_part, 0]), (4, 1));
    let [_, buffer] = unsafe { descriptor.read() };
    assert_eq!(unsafe { mead_rt::wide_to_string(buffer as *const u16) }.as_deref(), Some(r"\??\C:\dir\file.txt"));
    let part = unsafe { (file_part as *const u32).read() };
    assert_eq!(unsafe { mead_rt::wide_to_string(part as *const u16) }.as_deref(), Some("file.txt"));
    assert_eq!(call("RtlFreeHeap", &[0, 0, buffer]), (3, 1));
    assert!(!allocations.lock().unwrap().contains_key(&buffer));
}

unsafe fn dos_path_to_nt_string32(allocations: &Mutex<Allocations>, args: &[u32]) -> bool {
    let Some((path, part_offset)) = unsafe { mead_rt::wide_to_string(args[0] as *const u16) }
        .as_deref().and_then(mead_winapi::ntdll::dos_path_to_nt_string)
    else {
        return false;
    };
    let Some(buffer) = (unsafe { allocate_unicode_string32(allocations, args[1], &path) }) else {
        return false;
    };
    if args[2] != 0 {
        let part = part_offset.map_or(0, |offset| buffer + offset as u32 * 2);
        unsafe { (args[2] as *mut u32).write_unaligned(part) };
    }
    if args[3] != 0 {
        // RTL_RELATIVE_NAME_U contains a UNICODE_STRING and two pointers.
        unsafe { (args[3] as *mut [u32; 4]).write_unaligned([0; 4]) };
    }
    true
}

fn empty_x86_variant_string() -> u32 {
    static EMPTY: Mutex<Option<ExecutableMapping>> = Mutex::new(None);
    let mut empty = EMPTY.lock().unwrap();
    if empty.is_none() {
        *empty = ExecutableMapping::allocate_x86(2, 0).ok();
    }
    empty.as_ref().map_or(0, |mapping| mapping.base() as u32)
}

unsafe fn propvariant_string_vector(
    allocations: &Mutex<Allocations>, variant: u32, out: u32, count_out: u32,
) -> u32 {
    const INVALID: u32 = 0x8007_0057;
    let out = out as *mut u32;
    let count_out = count_out as *mut u32;
    if !out.is_null() {
        unsafe { out.write_unaligned(0) };
    }
    if !count_out.is_null() {
        unsafe { count_out.write_unaligned(0) };
    }
    if variant == 0 || out.is_null() || count_out.is_null() {
        return INVALID;
    }
    let variant = variant as *const u8;
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    let read_u32 = |base: *const u8, offset| unsafe { base.add(offset).cast::<u32>().read_unaligned() };
    let (values, count) = match kind {
        0x1008 | 0x101f => (read_u32(variant, 12), read_u32(variant, 8)),
        0x2008 => {
            let array = read_u32(variant, 8) as *const u8;
            if array.is_null()
                || unsafe { array.cast::<u16>().read_unaligned() } != 1
                || read_u32(array, 4) != 4
            {
                return INVALID;
            }
            (read_u32(array, 12), read_u32(array, 16))
        }
        _ => return INVALID,
    };
    let result = match unsafe { copy_guest_variant_strings(allocations, values, count, kind != 0x101f) } {
        Ok(result) => result,
        Err(status) => return status,
    };
    unsafe {
        out.write_unaligned(result);
        count_out.write_unaligned(count);
    }
    0
}

unsafe fn copy_guest_variant_strings(
    allocations: &Mutex<Allocations>, values: u32, count: u32, bstr: bool,
) -> Result<u32, u32> {
    const INVALID: u32 = 0x8007_0057;
    const OUT_OF_MEMORY: u32 = 0x8007_000e;
    if count == 0 {
        return Ok(0);
    }
    if values == 0 {
        return Err(INVALID);
    }
    let Some(size) = count.checked_mul(4) else { return Err(OUT_OF_MEMORY) };
    let result = low_allocate(allocations, size as usize);
    if result == 0 {
        return Err(OUT_OF_MEMORY);
    }
    let result_ptr = result as *mut u32;
    for index in 0..count as usize {
        let source = unsafe { (values as *const u32).add(index).read_unaligned() } as *const u16;
        let units = if source.is_null() {
            0
        } else if bstr {
            (unsafe { source.cast::<u8>().sub(4).cast::<u32>().read_unaligned() } / 2) as usize
        } else {
            let mut length = 0;
            while unsafe { source.add(length).read_unaligned() } != 0 {
                length += 1;
            }
            length
        };
        let destination = units.checked_add(1).and_then(|units| units.checked_mul(2))
            .and_then(|size| u32::try_from(size).ok())
            .map_or(0, |bytes| low_allocate(allocations, bytes as usize));
        if destination == 0 {
            let mut allocations = allocations.lock().unwrap();
            for allocated in 0..index {
                allocations.remove(&unsafe { result_ptr.add(allocated).read() });
            }
            allocations.remove(&result);
            return Err(OUT_OF_MEMORY);
        }
        unsafe {
            let text = destination as *mut u16;
            if units != 0 {
                ptr::copy_nonoverlapping(source.cast::<u8>(), text.cast::<u8>(), units * 2);
            }
            text.add(units).write(0);
            result_ptr.add(index).write(destination);
        }
    }
    Ok(result)
}

unsafe fn init_guest_variant_strings(allocations: &Mutex<Allocations>, strings: u32, count: u32, out: u32) -> u32 {
    if out == 0 {
        return 0x8007_0057;
    }
    let out = out as *mut u8;
    unsafe { out.write_bytes(0, 16) };
    let values = match unsafe { copy_guest_variant_strings(allocations, strings, count, false) } {
        Ok(values) => values,
        Err(status) => return status,
    };
    let values = if count == 0 { low_allocate(allocations, 1) } else { values };
    if values == 0 {
        return 0x8007_000e;
    }
    unsafe { out.cast::<[u32; 4]>().write_unaligned([0x101f, 0, count, values]) };
    0
}

unsafe fn release_storage_medium(
    allocations: &Mutex<Allocations>,
    address: u32,
    invoke: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<()> {
    if address == 0 {
        return Ok(());
    }
    let medium = address as *mut [u32; 3];
    let value = unsafe { medium.read_unaligned() };
    unsafe { medium.write_unaligned([0; 3]) };
    unsafe { release_storage_medium_value(allocations, value, invoke) }
}

unsafe fn release_storage_medium_value(
    allocations: &Mutex<Allocations>,
    [kind, handle, owner]: [u32; 3],
    mut invoke: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<()> {
    let mut release = |object: u32| {
        if object != 0 {
            let table = unsafe { (object as *const u32).read_unaligned() } as *const u32;
            invoke(unsafe { table.add(2).read_unaligned() }, object)?;
        }
        Ok(())
    };
    match kind {
        1 if owner == 0 => {
            allocations.lock().unwrap().remove(&handle);
        }
        2 if handle != 0 => {
            if owner == 0 {
                unsafe { f::DeleteFileW(handle as *const u16) };
            }
            allocations.lock().unwrap().remove(&handle);
        }
        4 | 8 => release(handle)?,
        16 if owner == 0 => {
            mead_winapi::user32::DeleteObject(handle as usize);
        }
        _ => {}
    }
    release(owner)
}

unsafe fn interface_variant_reference(
    dest: u32, source: u32, copy: bool, invoke: impl FnOnce(u32, u32) -> io::Result<()>,
) -> io::Result<Option<u32>> {
    if dest == 0 || source == 0 {
        return Ok(None);
    }
    let input = source as *const u8;
    let kind = unsafe { input.cast::<u16>().read_unaligned() };
    if !matches!(kind, 9 | 13 | 66..=69) {
        return Ok(None);
    }
    if copy && dest == source {
        return Ok(Some(0));
    }
    let object = unsafe { input.add(8).cast::<u32>().read_unaligned() };
    let output = dest as *mut u8;
    if !copy {
        unsafe { output.write_bytes(0, 16) };
    }
    if object != 0 {
        let table = unsafe { (object as *const u32).read_unaligned() } as *const u32;
        let method = unsafe { table.add(if copy { 1 } else { 2 }).read_unaligned() };
        invoke(method, object)?;
    }
    if copy {
        unsafe { output.cast::<[u32; 4]>().write_unaligned([u32::from(kind), 0, object, 0]) };
    }
    Ok(Some(0))
}

fn automation_variant_kind_supported(kind: u16) -> bool {
    matches!(kind, 0..=8 | 10..=11 | 14 | 16..=23) || kind & 0x6000 != 0
}

unsafe fn automation_variant_with_callbacks(
    allocations: &Mutex<Allocations>,
    dest: u32,
    source: Option<u32>,
    mut invoke: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<u32> {
    if dest == 0 || source == Some(0) {
        return Ok(0x8007_0057);
    }
    if source == Some(dest) {
        return Ok(0);
    }
    let is_interface = |address: u32| matches!(unsafe { (address as *const u16).read_unaligned() }, 9 | 13);
    if let Some(source) = source {
        let kind = unsafe { (source as *const u16).read_unaligned() };
        if !is_interface(source) && !automation_variant_kind_supported(kind) {
            return Ok(0x8002_0008);
        }
    }
    let status = if is_interface(dest) {
        unsafe { interface_variant_reference(dest, dest, false, &mut invoke) }?.unwrap()
    } else {
        unsafe { clear_guest_automation_variant(allocations, dest) }
    };
    if status != 0 {
        return Ok(status);
    }
    match source {
        Some(source) if is_interface(source) => {
            Ok(unsafe { interface_variant_reference(dest, source, true, invoke) }?.unwrap())
        }
        Some(source) => Ok(unsafe { copy_guest_automation_payload(allocations, dest, source) }),
        None => Ok(0),
    }
}

unsafe fn clear_guest_automation_variant(allocations: &Mutex<Allocations>, variant: u32) -> u32 {
    if variant == 0 {
        return 0x8007_0057;
    }
    let kind = unsafe { (variant as *const u16).read_unaligned() };
    if kind & 0x6000 == 0x2000 {
        return unsafe { clear_guest_variant(allocations, variant) };
    }
    if !automation_variant_kind_supported(kind) {
        return 0x8002_0008;
    }
    if kind == 8 {
        free_bstr(allocations, unsafe { ((variant + 8) as *const u32).read_unaligned() });
    }
    unsafe { (variant as *mut u16).write_unaligned(0) };
    0
}

unsafe fn copy_guest_automation_variant(allocations: &Mutex<Allocations>, dest: u32, source: u32) -> u32 {
    if dest == 0 || source == 0 {
        return 0x8007_0057;
    }
    if dest == source {
        return 0;
    }
    let kind = unsafe { (source as *const u16).read_unaligned() };
    if !automation_variant_kind_supported(kind) {
        return 0x8002_0008;
    }
    let status = unsafe { clear_guest_automation_variant(allocations, dest) };
    if status != 0 {
        return status;
    }
    unsafe { copy_guest_automation_payload(allocations, dest, source) }
}

unsafe fn copy_guest_automation_payload(allocations: &Mutex<Allocations>, dest: u32, source: u32) -> u32 {
    let kind = unsafe { (source as *const u16).read_unaligned() };
    if kind == 8 || kind & 0x6000 == 0x2000 {
        return unsafe { copy_guest_variant(allocations, dest, source) };
    }
    unsafe { ptr::copy(source as *const u8, dest as *mut u8, 16) };
    0
}

unsafe fn copy_low_property_string(
    allocations: &Mutex<Allocations>, source: *const u8, kind: u16,
) -> Result<u32, u32> {
    if source.is_null() {
        return Ok(0);
    }
    let (start, bytes, prefix, padding) = match kind {
        8 => {
            let start = unsafe { source.sub(4) };
            let bytes = unsafe { start.cast::<u32>().read_unaligned() };
            (start, bytes.checked_add(4).ok_or(0x8007_000eu32)? as usize, 4, 2)
        }
        30 => (source, unsafe { CStr::from_ptr(source.cast()) }.to_bytes_with_nul().len(), 0, 0),
        _ => {
            let mut units = 0;
            while unsafe { source.cast::<u16>().add(units).read_unaligned() } != 0 {
                units += 1;
            }
            (source, (units + 1) * 2, 0, 0)
        }
    };
    let total = bytes.checked_add(padding)
        .filter(|size| *size <= u32::MAX as usize).ok_or(0x8007_000eu32)?;
    let copy = low_allocate(allocations, total);
    if copy == 0 {
        return Err(0x8007_000e);
    }
    unsafe { ptr::copy_nonoverlapping(start, copy as *mut u8, bytes) };
    Ok(copy + prefix)
}

fn free_low_property_string(allocations: &mut Allocations, kind: u16, pointer: u32) {
    if let Some(base) = pointer.checked_sub(if kind == 8 { 4 } else { 0 }) {
        allocations.remove(&base);
    }
}

unsafe fn copy_low_property_string_vector(
    allocations: &Mutex<Allocations>, count: u32, kind: u16, sources: impl Iterator<Item = *const u8>,
) -> Result<u32, u32> {
    if count == 0 {
        return Ok(0);
    }
    let bytes = count.checked_mul(4).ok_or(0x8007_000eu32)?;
    let address = low_allocate(allocations, bytes as usize);
    if address == 0 {
        return Err(0x8007_000e);
    }
    let table = address as *mut u32;
    for (index, source) in sources.enumerate() {
        match unsafe { copy_low_property_string(allocations, source, kind) } {
            Ok(copy) => unsafe { table.add(index).write_unaligned(copy) },
            Err(status) => {
                let mut blocks = allocations.lock().unwrap();
                for old in 0..index {
                    free_low_property_string(&mut blocks, kind, unsafe { table.add(old).read_unaligned() });
                }
                blocks.remove(&address);
                return Err(status);
            }
        }
    }
    Ok(address)
}

unsafe fn copy_guest_variant(allocations: &Mutex<Allocations>, dest: u32, source: u32) -> u32 {
    const INVALID: u32 = 0x8007_0057;
    const OUT_OF_MEMORY: u32 = 0x8007_000e;
    if dest == 0 || source == 0 { return INVALID; }
    if dest == source { return 0; }
    let source = source as *const u8;
    let dest = dest as *mut u8;
    let kind = unsafe { source.cast::<u16>().read_unaligned() };
    let data = unsafe { source.add(8) };
    unsafe { dest.write_bytes(0, 16) };
    let data_out = unsafe { dest.add(8) };
    let read_u32 = |field: *const u8| unsafe { field.cast::<u32>().read_unaligned() };
    if kind & 0x6000 == 0x2000 {
        let array = match unsafe { safearray::copy(allocations, read_u32(data)) } {
            Ok(array) => array,
            Err(status) => return status,
        };
        unsafe {
            data_out.cast::<u32>().write_unaligned(array);
            dest.cast::<u16>().write_unaligned(kind);
        }
        return 0;
    }
    if mead_winapi::ole::is_clipboard_variant(kind) {
        let value = match unsafe { mead_winapi::ole::ClipboardValue::read(source, true) } {
            Ok(value) => value,
            Err(error) => return error as u32,
        };
        return unsafe {
            value.write(dest, true, |size| low_allocate(allocations, size) as usize, |address| {
                allocations.lock().unwrap().remove(&(address as u32));
            }) as u32
        };
    }
    let payload_bytes = match kind {
        0 | 1 => 0,
        16 | 17 => 1,
        2 | 11 | 18 => 2,
        3 | 4 | 10 | 19 | 22 | 23 => 4,
        5..=7 | 20 | 21 | 64 => 8,
        14 => {
            unsafe { ptr::copy_nonoverlapping(source, dest, 16) };
            return 0;
        }
        72 => return unsafe { init_guest_clsid_variant(allocations, read_u32(data), dest as u32) },
        8 | 30 | 31 => {
            let text = read_u32(data) as *const u8;
            let address = match unsafe { copy_low_property_string(allocations, text, kind) } {
                Ok(address) => address,
                Err(status) => return status,
            };
            unsafe { data_out.cast::<u32>().write_unaligned(address) };
            0
        }
        kind if mead_winapi::ole::propvariant_string_vector(kind) || mead_winapi::ole::propvariant_inline_sequence_width(kind).is_some() => {
            let count = read_u32(data);
            let values = read_u32(unsafe { data.add(4) });
            if count != 0 && values == 0 { return INVALID; }
            let copied = if mead_winapi::ole::propvariant_string_vector(kind) {
                let sources = (0..count as usize).map(|index| read_u32(
                    unsafe { (values as *const u8).add(index * 4) }
                ) as *const u8);
                match unsafe { copy_low_property_string_vector(allocations, count, kind & 0xfff, sources) } {
                    Ok(copied) => copied,
                    Err(status) => return status,
                }
            } else if count == 0 {
                0
            } else {
                let width = mead_winapi::ole::propvariant_inline_sequence_width(kind).unwrap();
                let Some(bytes) = count.checked_mul(width as u32) else {
                    return OUT_OF_MEMORY;
                };
                let base = low_allocate(allocations, bytes as usize);
                if base == 0 { return OUT_OF_MEMORY; }
                unsafe { ptr::copy_nonoverlapping(values as *const u8, base as *mut u8, bytes as usize) };
                base
            };
            unsafe { data_out.cast::<[u32; 2]>().write_unaligned([count, copied]) };
            0
        }
        _ => return 0x8002_0005,
    };
    if payload_bytes != 0 {
        unsafe { ptr::copy_nonoverlapping(data, data_out, payload_bytes) };
    }
    unsafe { dest.cast::<u16>().write_unaligned(kind) };
    0
}

unsafe fn init_guest_clsid_variant(allocations: &Mutex<Allocations>, guid: u32, out: u32) -> u32 {
    if out == 0 {
        return 0x8007_0057;
    }
    let out = out as *mut u8;
    unsafe { out.write_bytes(0, 16) };
    if guid == 0 {
        return 0x8007_0057;
    }
    let copy = low_allocate(allocations, 16);
    if copy == 0 {
        return 0x8007_000e;
    }
    unsafe {
        (copy as *mut [u8; 16]).write_unaligned((guid as *const [u8; 16]).read_unaligned());
        out.add(8).cast::<u32>().write_unaligned(copy);
        out.cast::<u16>().write_unaligned(72);
    }
    0
}

unsafe fn init_guest_guid_string(
    allocations: &Mutex<Allocations>, guid: u32, out: u32, property_variant: bool,
) -> u32 {
    if out == 0 {
        return 0x8007_0057;
    }
    let out = out as *mut u8;
    unsafe { out.write_bytes(0, 16) };
    if guid == 0 {
        return 0x8000_4005;
    }
    let (text, kind) = if property_variant {
        (low_allocate(allocations, 78), 31)
    } else {
        (unsafe { allocate_bstr(allocations, 0, 38) }, 8)
    };
    if text == 0 {
        return 0x8007_000e;
    }
    unsafe {
        mead_winapi::ole::StringFromGUID2(guid as *const u8, text as *mut u16, 39);
        out.add(8).cast::<u32>().write_unaligned(text);
        out.cast::<u16>().write_unaligned(kind);
    }
    0
}

unsafe fn init_guest_plain_vector(
    allocations: &Mutex<Allocations>, source: u32, count: u32, out: u32, kind: u16, size: u32,
) -> u32 {
    if out == 0 {
        return 0x8007_0057;
    }
    let out = out as *mut u8;
    unsafe { out.write_bytes(0, 16) };
    let Some(bytes) = count.checked_mul(size) else { return 0x8007_000e };
    if bytes != 0 {
        if source == 0 {
            return 0x8007_0057;
        }
        let copy = low_allocate(allocations, bytes as usize);
        if copy == 0 {
            return 0x8007_000e;
        }
        unsafe {
            ptr::copy_nonoverlapping(source as *const u8, copy as *mut u8, bytes as usize);
            out.add(12).cast::<u32>().write_unaligned(copy);
        }
    }
    unsafe {
        out.add(8).cast::<u32>().write_unaligned(count);
        out.cast::<u16>().write_unaligned(kind);
    }
    0
}

unsafe fn clear_guest_variant(allocations: &Mutex<Allocations>, variant: u32) -> u32 {
    if variant == 0 {
        return 0x8007_0057;
    }
    let variant = variant as *mut u8;
    let kind = unsafe { variant.cast::<u16>().read_unaligned() };
    if kind & 0x6000 == 0x2000 {
        let array = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
        let status = unsafe { safearray::destroy(allocations, array) };
        if status == 0 {
            unsafe { variant.write_bytes(0, 16) };
        }
        return status;
    }
    if mead_winapi::ole::is_clipboard_variant(kind) {
        let mut blocks = allocations.lock().unwrap();
        unsafe {
            mead_winapi::ole::clear_clipboard_variant(variant, true, |address| {
                blocks.remove(&(address as u32));
            });
        }
        return 0;
    }
    let mut allocations = allocations.lock().unwrap();
    match kind {
        8 => {
            let value = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
            if let Some(base) = value.checked_sub(4) {
                allocations.remove(&base);
            }
        }
        30 | 31 | 72 => {
            let value = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
            allocations.remove(&value);
        }
        kind if mead_winapi::ole::propvariant_string_vector(kind) || mead_winapi::ole::propvariant_inline_sequence_width(kind).is_some() => {
            let count = unsafe { variant.add(8).cast::<u32>().read_unaligned() };
            let values = unsafe { variant.add(12).cast::<u32>().read_unaligned() };
            if mead_winapi::ole::propvariant_string_vector(kind) && values != 0 {
                for index in 0..count as usize {
                    let value = unsafe { (values as *const u32).add(index).read_unaligned() };
                    let base_kind = kind & 0xfff;
                    if value.checked_sub(if base_kind == 8 { 4 } else { 0 }) != Some(values) {
                        free_low_property_string(&mut allocations, base_kind, value);
                    }
                }
            }
            allocations.remove(&values);
        }
        0..=7 | 10 | 11 | 14 | 16..=23 | 64 => {}
        _ => return 0x8000_4001,
    }
    unsafe { variant.write_bytes(0, 16) };
    0
}

unsafe fn guest_propvariant_with_callbacks(
    allocations: &Mutex<Allocations>,
    dest: u32,
    source: u32,
    copy: bool,
    invoke: &mut impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<u32> {
    if dest == 0 || source == 0 {
        return Ok(0x8007_0057);
    }
    if copy && dest == source {
        return Ok(0);
    }
    let input = source as *const u8;
    let output = dest as *mut u8;
    let kind = unsafe { input.cast::<u16>().read_unaligned() };
    if kind != 0x100c { // VT_VECTOR | VT_VARIANT
        if let Some(status) = unsafe { interface_variant_reference(dest, source, copy, &mut *invoke) }? {
            return Ok(status);
        }
        return Ok(if copy {
            unsafe { copy_guest_variant(allocations, dest, source) }
        } else {
            unsafe { clear_guest_variant(allocations, dest) }
        });
    }

    let count = unsafe { input.add(8).cast::<u32>().read_unaligned() };
    let entries = unsafe { input.add(12).cast::<u32>().read_unaligned() };
    let Some(bytes) = count.checked_mul(16) else { return Ok(0x8007_0057) };
    if copy {
        unsafe { output.write_bytes(0, 16) };
    }
    if (count != 0 && entries == 0) || u64::from(entries) + u64::from(bytes) > (1u64 << 32) {
        return Ok(0x8007_0057);
    }
    if !copy {
        for offset in (0..bytes).step_by(16) {
            let entry = entries + offset;
            let status = unsafe { guest_propvariant_with_callbacks(allocations, entry, entry, false, invoke) }?;
            if status != 0 {
                return Ok(status);
            }
        }
        allocations.lock().unwrap().remove(&entries);
        unsafe { output.write_bytes(0, 16) };
        return Ok(0);
    }

    let result = if bytes == 0 { 0 } else { low_allocate(allocations, bytes as usize) };
    if bytes != 0 && result == 0 {
        return Ok(0x8007_000e);
    }
    for offset in (0..bytes).step_by(16) {
        let status = unsafe {
            guest_propvariant_with_callbacks(allocations, result + offset, entries + offset, true, invoke)
        };
        if !matches!(status, Ok(0)) {
            for previous in (0..offset).step_by(16) {
                let entry = result + previous;
                let _ = unsafe { guest_propvariant_with_callbacks(allocations, entry, entry, false, invoke) };
            }
            allocations.lock().unwrap().remove(&result);
            return status;
        }
    }
    unsafe {
        output.cast::<u16>().write_unaligned(kind);
        output.add(8).cast::<[u32; 2]>().write_unaligned([count, result]);
    }
    Ok(0)
}

unsafe fn clear_guest_propvariant_array(
    allocations: &Mutex<Allocations>, count: u32, array: u32,
    mut invoke: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<u32> {
    const INVALID: u32 = 0x8003_0057;
    if array == 0 {
        return Ok(0);
    }
    if u64::from(array) + u64::from(count) * 16 > (1u64 << 32) {
        return Ok(INVALID);
    }
    let mut result = 0;
    for index in 0..count {
        let entry = array + index * 16;
        let status = unsafe { guest_propvariant_with_callbacks(allocations, entry, entry, false, &mut invoke) }?;
        if status == 0x8000_4001 {
            result = INVALID;
        } else if result == 0 {
            result = status;
        }
    }
    Ok(result)
}

#[test]
fn x86_propvariant_variant_vector_retains_interfaces_and_rolls_back_failed_copies() {
    let allocations = Mutex::new(Allocations::default());
    let headers = low_allocate(&allocations, 48);
    let entries = low_allocate(&allocations, 32);
    assert_ne!(headers, 0);
    assert_ne!(entries, 0);
    let dest = headers + 16;
    let object = headers + 32;
    let mut calls = Vec::new();
    let mut invoke = |method, target| {
        assert_eq!(target, object);
        calls.push(method);
        Ok(())
    };
    unsafe {
        (object as *mut [u32; 4]).write([object + 4, 0, 11, 22]);
        (headers as *mut [u32; 4]).write([0x100c, 0, 2, entries]);
        (entries as *mut [u32; 8]).write([13, 0, object, 0, 0xffff, 0, 0, 0]);
        assert_ne!(guest_propvariant_with_callbacks(&allocations, dest, headers, true, &mut invoke).unwrap(), 0);
        assert_eq!((dest as *const [u32; 4]).read(), [0; 4]);
        assert_eq!(allocations.lock().unwrap().blocks.len(), 2);
        ((entries + 16) as *mut [u32; 4]).write([19, 0, 42, 0]);
        assert_eq!(guest_propvariant_with_callbacks(&allocations, dest, headers, true, &mut invoke).unwrap(), 0);
        let copy = ((dest + 12) as *const u32).read();
        assert_ne!(copy, entries);
        assert_eq!(clear_guest_propvariant_array(&allocations, 1, headers, &mut invoke).unwrap(), 0);
        assert_eq!(((copy + 16) as *const [u32; 4]).read(), [19, 0, 42, 0]);
        assert_eq!(guest_propvariant_with_callbacks(&allocations, dest, dest, false, &mut invoke).unwrap(), 0);
        assert_eq!(allocations.lock().unwrap().blocks.len(), 1);
    }
    assert_eq!(calls, [11, 22, 11, 22, 22]);
}

#[test]
fn x86_free_propvariant_array_releases_interfaces_and_blob_objects() {
    let allocations = Mutex::new(Allocations::default());
    let array = low_allocate(&allocations, 48);
    let blob = low_allocate(&allocations, 3);
    let object = low_allocate(&allocations, 16);
    assert!(array != 0 && blob != 0 && object != 0);
    unsafe {
        (object as *mut [u32; 4]).write_unaligned([object + 4, 0, 0, 0x1234]);
        (array as *mut [u32; 12]).write_unaligned([13, 0, object, 0, 0xffff, 0, 0, 0, 70, 0, 3, blob]);
        let mut calls = 0;
        assert_eq!(clear_guest_propvariant_array(&allocations, 3, array, |method, target| {
            assert_eq!((method, target), (0x1234, object));
            calls += 1;
            Ok(())
        }).unwrap(), 0x8003_0057);
        assert_eq!(calls, 1);
        let words = (array as *const [u32; 12]).read_unaligned();
        assert_eq!(&words[..4], &[0; 4]);
        assert_eq!(&words[8..], &[0; 4]);
    }
    let blocks = allocations.lock().unwrap();
    assert!(blocks.contains_key(&array));
    assert!(!blocks.contains_key(&blob));
}

#[test]
fn x86_byte_bstr_retains_odd_length_and_terminator() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 8);
    assert_ne!(source, 0);
    let call = |name: &str, arguments: &[u32]| {
        let import = Import { dll: "oleaut32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, arguments, 0, [0; 2], &allocations) }.unwrap()
    };
    unsafe { ptr::copy_nonoverlapping(b"a\0b".as_ptr(), source as *mut u8, 3) };
    let (argc, string) = call("SysAllocStringByteLen", &[source, 3]);
    assert_eq!(argc, 2);
    assert_ne!(string, 0);
    assert_eq!(call("SysStringByteLen", &[string]), (1, 3));
    assert_eq!(call("SysStringLen", &[string]), (1, 1));
    assert_eq!(unsafe { std::slice::from_raw_parts(string as *const u8, 5) }, b"a\0b\0\0");
    assert_eq!(call("SysFreeString", &[string]), (1, 0));
    assert!(!allocations.lock().unwrap().range_for(string - 4, 1));
}

#[test]
fn x86_interface_variant_uses_32bit_com_vtable_slots() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 64);
    assert_ne!(source, 0);
    let dest = source + 16;
    let object = source + 32;
    let table = source + 40;
    unsafe {
        (object as *mut u32).write(table);
        (table as *mut [u32; 3]).write([0, 11, 22]);
        (source as *mut [u32; 4]).write([13, 0, object, 0]);
        assert_eq!(interface_variant_reference(dest, source, true, |method, argument| {
            assert_eq!((method, argument), (11, object));
            Ok(())
        }).unwrap(), Some(0));
        assert_eq!((dest as *const [u32; 4]).read(), [13, 0, object, 0]);
        assert_eq!(interface_variant_reference(dest, dest, false, |method, argument| {
            assert_eq!((method, argument), (22, object));
            assert_eq!((dest as *const [u32; 4]).read(), [0; 4]);
            Ok(())
        }).unwrap(), Some(0));
        assert_eq!((source as *const [u32; 4]).read(), [13, 0, object, 0]);
        (dest as *mut [u32; 4]).write([9, 0, object, 0]);
        let mut calls = Vec::new();
        assert_eq!(automation_variant_with_callbacks(&allocations, dest, Some(source), |method, target| {
            calls.push((method, target));
            Ok(())
        }).unwrap(), 0);
        assert_eq!(calls, [(22, object), (11, object)]);
        assert_eq!((dest as *const [u32; 4]).read(), [13, 0, object, 0]);

        (dest as *mut [u32; 3]).write([4, object, object]);
        calls.clear();
        release_storage_medium(&allocations, dest, |method, target| {
            calls.push((method, target));
            Ok(())
        }).unwrap();
        assert_eq!(calls, [(22, object), (22, object)]);
        assert_eq!((dest as *const [u32; 3]).read(), [0; 3]);

        let global = low_allocate(&allocations, 16);
        assert_ne!(global, 0);
        (dest as *mut [u32; 3]).write([1, global, 0]);
        release_storage_medium(&allocations, dest, |_, _| unreachable!()).unwrap();
        assert!(!allocations.lock().unwrap().contains_key(&global));
    }
}

#[test]
fn x86_safearray_preserves_locked_variant_and_copies_independently() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 16);
    let copy = low_allocate(&allocations, 16);
    let output = low_allocate(&allocations, 8);
    assert!(source != 0 && copy != 0 && output != 0);
    let invoke = |name: &str, args: &[u32]| unsafe {
        dispatch(
            &Import { dll: "oleaut32.dll".into(), name: name.into() },
            args, 0, [0; 2], &allocations,
        ).unwrap().1
    };
    let array = invoke("SafeArrayCreateVector", &[17, (-2i32) as u32, 3]);
    assert_ne!(array, 0);
    unsafe {
        (source as *mut u16).write_unaligned(0x2011);
        ((source + 8) as *mut u32).write_unaligned(array);
        assert_eq!(invoke("SafeArrayAccessData", &[array, output]), 0);
        let data = (output as *const u32).read_unaligned();
        ((output + 4) as *mut i32).write_unaligned(-1);
        assert_eq!(invoke("SafeArrayPtrOfIndex", &[array, output + 4, output]), 0);
        assert_eq!((output as *const u32).read_unaligned(), data + 1);
        (data as *mut [u8; 3]).write_unaligned([7, 8, 9]);
        assert_eq!(invoke("VariantClear", &[source]), 0x8002_000d);
        assert_eq!(invoke("VariantCopy", &[source, copy]), 0x8002_000d);
        assert_eq!((source as *const u16).read_unaligned(), 0x2011);
        assert_eq!(invoke("SafeArrayUnaccessData", &[array]), 0);
        assert_eq!(invoke("VariantCopy", &[copy, source]), 0);
        assert_eq!(invoke("VariantClear", &[source]), 0);
        assert_eq!(mead_winapi::ole::propvariant_to_buffer(copy as *const u8, output as *mut u8, 3, true), 0);
        assert_eq!((output as *const [u8; 3]).read_unaligned(), [7, 8, 9]);
        assert_eq!(clear_guest_variant(&allocations, copy), 0);
    }
}

#[test]
fn x86_propvariant_scalar_currency_error_and_decimal_round_trip() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 16);
    let dest = low_allocate(&allocations, 16);
    assert_ne!(source, 0);
    assert_ne!(dest, 0);
    for value in [[6u64, (-123456i64) as u64], [10, 0x8000_4005],
        [0x0123_4567_8003_000e, 0x89ab_cdef_0123_4567]]
    {
        unsafe {
            (source as *mut [u64; 2]).write_unaligned(value);
            assert_eq!(copy_guest_variant(&allocations, dest, source), 0);
            assert_eq!((dest as *const [u64; 2]).read_unaligned(), value);
            assert_eq!(clear_guest_variant(&allocations, dest), 0);
            assert_eq!((dest as *const [u64; 2]).read_unaligned(), [0; 2]);
        }
    }
}

#[test]
fn x86_propvariant_copies_and_clears_ansi_and_counted_values() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 16);
    let dest = low_allocate(&allocations, 16);
    for (kind, offset, count, bytes) in [
        (30u16, 8, 0, b"\xffX\0".as_slice()),
        (65, 12, 3, b"A\0B".as_slice()),
        (0x1012, 12, 2, &[1, 2, 3, 4]),
        (0x1048, 12, 1, &[0x42; 16]),
    ] {
        let payload = low_allocate(&allocations, bytes.len());
        assert_ne!(payload, 0);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), payload as *mut u8, bytes.len());
            (source as *mut u16).write_unaligned(kind);
            if offset == 12 {
                ((source + 8) as *mut u32).write_unaligned(count);
            }
            ((source + offset) as *mut u32).write_unaligned(payload);
            assert_eq!(copy_guest_variant(&allocations, dest, source), 0);
            let copy = ((dest + offset) as *const u32).read_unaligned();
            assert_ne!(copy, payload);
            assert_eq!(clear_guest_variant(&allocations, source), 0);
            assert_eq!((dest as *const u16).read_unaligned(), kind);
            if offset == 12 {
                assert_eq!(((dest + 8) as *const u32).read_unaligned(), count);
            }
            assert_eq!(std::slice::from_raw_parts(copy as *const u8, bytes.len()), bytes);
            assert_eq!(clear_guest_variant(&allocations, dest), 0);
            assert!(!allocations.lock().unwrap().contains_key(&copy));
            assert_eq!((dest as *const [u8; 16]).read_unaligned(), [0; 16]);
        }
    }
}

#[test]
fn x86_propvariant_byte_vector_copies_before_source_clear() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 4);
    let variant = low_allocate(&allocations, 16);
    let copy = low_allocate(&allocations, 16);
    let init = Import { dll: "propsys.dll".into(), name: "InitPropVariantFromBuffer".into() };
    assert!(source != 0 && variant != 0 && copy != 0);
    unsafe {
        (source as *mut [u8; 4]).write_unaligned([1, 2, 3, 4]);
        assert_eq!(dispatch(&init, &[source, 4, variant], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((variant as *const u16).read_unaligned(), 0x1011);
        assert_eq!(copy_guest_variant(&allocations, copy, variant), 0);
        assert_eq!(clear_guest_variant(&allocations, variant), 0);
        assert_eq!(((copy + 8) as *const u32).read_unaligned(), 4);
        let bytes = ((copy + 12) as *const u32).read_unaligned();
        assert_eq!((bytes as *const [u8; 4]).read_unaligned(), [1, 2, 3, 4]);
        let extract = Import { dll: "propsys.dll".into(), name: "PropVariantToBuffer".into() };
        (source as *mut [u8; 4]).write_unaligned([9; 4]);
        assert_eq!(dispatch(&extract, &[copy, source, 5], 0, [0; 2], &allocations), Some((3, 0x8000_4005)));
        assert_eq!((source as *const [u8; 4]).read_unaligned(), [9; 4]);
        assert_eq!(dispatch(&extract, &[copy, source, 3], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((source as *const [u8; 4]).read_unaligned(), [1, 2, 3, 9]);
        assert_eq!(clear_guest_variant(&allocations, copy), 0);
        let initialize_array = Import { dll: "propsys.dll".into(), name: "InitVariantFromBuffer".into() };
        assert_eq!(dispatch(&initialize_array, &[source, 4, variant], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((variant as *const u16).read_unaligned(), 0x2011);
        (source as *mut [u8; 4]).write_unaligned([0; 4]);
        let extract_array = Import { dll: "propsys.dll".into(), name: "VariantToBuffer".into() };
        assert_eq!(dispatch(&extract_array, &[variant, source, 4], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((source as *const [u8; 4]).read_unaligned(), [1, 2, 3, 9]);
        assert_eq!(clear_guest_automation_variant(&allocations, variant), 0);
        let init_times = Import { dll: "propsys.dll".into(), name: "InitPropVariantFromFileTimeVector".into() };
        let time = 0x1234_5678_9abc_def0u64;
        (copy as *mut u64).write_unaligned(time);
        assert_eq!(dispatch(&init_times, &[copy, 1, variant], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((variant as *const u16).read_unaligned(), 0x1040);
        assert_eq!(((variant + 8) as *const u32).read_unaligned(), 1);
        let count = Import { dll: "propsys.dll".into(), name: "PropVariantGetElementCount".into() };
        assert_eq!(dispatch(&count, &[variant], 0, [0; 2], &allocations), Some((1, 1)));
        let ticks = ((variant + 12) as *const u32).read_unaligned();
        assert_eq!((ticks as *const u64).read_unaligned(), time);
        let get_time = Import { dll: "propsys.dll".into(), name: "PropVariantGetFileTimeElem".into() };
        (copy as *mut u64).write_unaligned(0);
        assert_eq!(dispatch(&get_time, &[variant, 0, copy], 0, [0; 2], &allocations), Some((3, 0)));
        assert_eq!((copy as *const u64).read_unaligned(), time);
        let extract_times = Import { dll: "propsys.dll".into(), name: "PropVariantToFileTimeVectorAlloc".into() };
        assert_eq!(dispatch(&extract_times, &[variant, copy, copy + 4], 0, [0; 2], &allocations), Some((3, 0)));
        let extracted = (copy as *const u32).read_unaligned();
        assert_eq!(((copy + 4) as *const u32).read_unaligned(), 1);
        assert_eq!(clear_guest_variant(&allocations, variant), 0);
        assert_eq!((extracted as *const u64).read_unaligned(), time);
        assert!(allocations.lock().unwrap().remove(&extracted).is_some());
        assert_eq!(clear_guest_variant(&allocations, variant), 0);
    }
}

#[test]
fn x86_propvariant_guid_reads_guest_pointer_and_windows_byte_order() {
    let allocations = Mutex::new(Allocations::default());
    let variant = low_allocate(&allocations, 16);
    let string = low_allocate(&allocations, 78);
    let out = low_allocate(&allocations, 16);
    let copy = low_allocate(&allocations, 16);
    assert!(variant != 0 && string != 0 && out != 0 && copy != 0);
    let import = Import { dll: "propsys.dll".into(), name: "PropVariantToGUID".into() };
    let init = Import { dll: "propsys.dll".into(), name: "InitPropVariantFromCLSID".into() };
    let expected = [0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    unsafe {
        for (index, unit) in "{00112233-4455-6677-8899-AABBCCDDEEFF}".encode_utf16().enumerate() {
            (string as *mut u16).add(index).write_unaligned(unit);
        }
        (variant as *mut u16).write_unaligned(31);
        ((variant + 8) as *mut u32).write_unaligned(string);
        assert_eq!(dispatch(&import, &[variant, out], 0, [0; 2], &allocations), Some((2, 0)));
        assert_eq!((out as *const [u8; 16]).read_unaligned(), expected);
        assert_eq!(dispatch(&init, &[out, variant], 0, [0; 2], &allocations), Some((2, 0)));
        assert_eq!(copy_guest_variant(&allocations, copy, variant), 0);
        assert_ne!(((variant + 8) as *const u32).read_unaligned(), ((copy + 8) as *const u32).read_unaligned());
        assert_eq!(clear_guest_variant(&allocations, variant), 0);
        assert_eq!(dispatch(&import, &[copy, out], 0, [0; 2], &allocations), Some((2, 0)));
        assert_eq!((out as *const [u8; 16]).read_unaligned(), expected);
        assert_eq!(clear_guest_variant(&allocations, copy), 0);
        for (name, kind) in [
            ("InitPropVariantFromGUIDAsBuffer", 0x1011),
            ("InitPropVariantFromGUIDAsString", 31),
            ("InitVariantFromGUIDAsString", 8),
        ] {
            let init = Import { dll: "propsys.dll".into(), name: name.into() };
            assert_eq!(dispatch(&init, &[out, variant], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((variant as *const u16).read_unaligned(), kind);
            if kind != 0x1011 {
                let text = ((variant + 8) as *const u32).read_unaligned();
                assert_eq!(
                    mead_rt::wide_to_string(text as *const u16).as_deref(),
                    Some("{00112233-4455-6677-8899-AABBCCDDEEFF}")
                );
            }
            assert_eq!(copy_guest_variant(&allocations, copy, variant), 0);
            assert_eq!(clear_guest_variant(&allocations, variant), 0);
            assert_eq!(dispatch(&import, &[copy, out], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((out as *const [u8; 16]).read_unaligned(), expected);
            assert_eq!(clear_guest_variant(&allocations, copy), 0);
        }
        (variant as *mut u16).write_unaligned(72);
        ((variant + 8) as *mut u32).write_unaligned(string);
        (string as *mut [u8; 16]).write_unaligned(expected);
        assert_eq!(dispatch(&import, &[variant, out], 0, [0; 2], &allocations), Some((2, 0)));
        assert_eq!((out as *const [u8; 16]).read_unaligned(), expected);
    }
}

#[test]
fn x86_propvariant_string_default_preserves_guest_pointers() {
    let allocations = Mutex::new(Allocations::default());
    let variant = low_allocate(&allocations, 16);
    let fallback = low_allocate(&allocations, 4);
    let text = low_allocate(&allocations, 4);
    let import = Import {
        dll: "propsys.dll".into(),
        name: "PropVariantToStringWithDefault".into(),
    };
    assert_ne!(variant, 0);
    assert_ne!(fallback, 0);
    assert_ne!(text, 0);
    let arguments = [variant, fallback];
    unsafe {
        assert_eq!(dispatch(&import, &arguments, 0, [0; 2], &allocations), Some((2, fallback)));
        (variant as *mut u16).write_unaligned(31);
        ((variant + 8) as *mut u32).write_unaligned(text);
        assert_eq!(dispatch(&import, &arguments, 0, [0; 2], &allocations), Some((2, text)));
        (variant as *mut u16).write_unaligned(8);
        ((variant + 8) as *mut u32).write_unaligned(0);
        let (_, empty) = dispatch(&import, &arguments, 0, [0; 2], &allocations).unwrap();
        assert_ne!(empty, 0);
        assert_ne!(empty, fallback);
        assert_eq!((empty as *const u16).read_unaligned(), 0);
    }
}

#[test]
fn x86_progid_from_clsid_returns_guest_task_memory() {
    const CHILD: &str = "MEAD_TEST_PROGID_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("mead-test-progid-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "run_x86::x86_progid_from_clsid_returns_guest_task_memory"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &dir)
            .status().unwrap();
        if dir.exists() {
            std::fs::remove_dir_all(dir).unwrap();
        }
        assert!(status.success());
        return;
    }
    let clsid_text = "{88D96A05-F192-11D4-A65F-0040963251E5}";
    mead_winapi::advapi32::installer_registry_write_strings(vec![
        (format!(r"HKCU\Software\Classes\CLSID\{clsid_text}\ProgID"), String::new(), "Mead.TestXml.6".into()),
        (format!(r"HKCU\Software\Classes\CLSID\{clsid_text}\TreatAs"), String::new(), "{00112233-4455-6677-8899-AABBCCDDEEFF}".into()),
        (format!(r"HKCU\Software\Classes\CLSID\{clsid_text}\AutoTreatAs"), String::new(), "{00112233-4455-6677-8899-AABBCCDDEEFF}".into()),
        (r"HKCU\Software\Classes\Mead.TestXml.6\CLSID".into(), String::new(), clsid_text.into()),
    ]).unwrap();
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 32);
    assert_ne!(buffer, 0);
    let output = buffer + 16;
    let fields = output as *mut [u32; 2];
    for dll in ["ole32.dll", "combase.dll"] {
        let name = "ProgIDFromCLSID";
        assert!(DYNAMIC.contains(&(dll, name)));
        let import = Import { dll: dll.into(), name: name.into() };
        let free = Import { dll: dll.into(), name: "CoTaskMemFree".into() };
        unsafe {
            (buffer as *mut u128).write_unaligned(0xe551329640005fa6_11d4f19288d96a05);
            fields.write([0, 0xfeed_beef]);
            assert_eq!(dispatch(&import, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0)));
            let [text, guard] = fields.read();
            assert_ne!(text, 0);
            assert_eq!(guard, 0xfeed_beef);
            assert_eq!(mead_rt::wide_to_string(text as *const u16).as_deref(), Some("Mead.TestXml.6"));
            let name = "CLSIDFromProgIDEx";
            assert!(DYNAMIC.contains(&(dll, name)));
            let resolve = Import { dll: dll.into(), name: name.into() };
            (buffer as *mut u128).write_unaligned(0);
            assert_eq!(dispatch(&resolve, &[text, buffer], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((buffer as *const u128).read_unaligned(), 0xe551329640005fa6_11d4f19288d96a05);
            assert_eq!(dispatch(&free, &[text], 0, [0; 2], &allocations), Some((1, 0)));
            (buffer as *mut u128).write_unaligned(u128::MAX);
            assert_eq!(dispatch(&import, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0x8004_0154)));
            assert_eq!(fields.read(), [0, 0xfeed_beef]);
            let name = "CoGetTreatAsClass";
            assert!(DYNAMIC.contains(&(dll, name)));
            let treat_as = Import { dll: dll.into(), name: name.into() };
            assert_eq!(dispatch(&treat_as, &[buffer, buffer], 0, [0; 2], &allocations), Some((2, 1)));
            assert_eq!((buffer as *const u128).read_unaligned(), u128::MAX);
            (buffer as *mut u128).write_unaligned(0xe551329640005fa6_11d4f19288d96a05);
            assert_eq!(dispatch(&treat_as, &[buffer, buffer], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((buffer as *const u128).read_unaligned(), 0xffeeddccbbaa9988_6677445500112233);
            let name = "CoTreatAsClass";
            assert!(DYNAMIC.contains(&(dll, name)));
            let set = Import { dll: dll.into(), name: name.into() };
            (buffer as *mut u128).write_unaligned(0xe551329640005fa6_11d4f19288d96a05);
            (output as *mut u128).write_unaligned(0);
            assert_eq!(dispatch(&set, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!(dispatch(&treat_as, &[buffer, output], 0, [0; 2], &allocations), Some((2, 1)));
            (output as *mut u128).write_unaligned(42);
            assert_eq!(dispatch(&set, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!(dispatch(&treat_as, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((output as *const u128).read_unaligned(), 42);
            assert_eq!(dispatch(&set, &[buffer, buffer], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!(dispatch(&treat_as, &[buffer, output], 0, [0; 2], &allocations), Some((2, 0)));
            assert_eq!((output as *const u128).read_unaligned(), 0xffeeddccbbaa9988_6677445500112233);
        }
    }
    assert_eq!(allocations.lock().unwrap().blocks.len(), 1);
}

#[test]
fn x86_ole_numeric_conversions_handle_double_words_and_rounding() {
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 12);
    assert_ne!(output, 0);
    let call = |ordinal, args: &[u32]| {
        let dll = "oleaut32.dll";
        let name = import_name(dll, &Symbol::Ordinal(ordinal));
        assert!(DYNAMIC.contains(&(dll, name.as_str())));
        assert!(mead_winapi::resolve_ordinal(dll, ordinal).is_some());
        let import = Import { dll: dll.into(), name };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let double = |number: f64| {
        let bits = number.to_bits();
        [bits as u32, (bits >> 32) as u32, output]
    };
    unsafe {
        assert_eq!(call(61, &double(2.5)), (3, 0));
        assert_eq!((output as *const i32).read(), 2);
        assert_eq!(call(61, &double(-3.5)), (3, 0));
        assert_eq!((output as *const i32).read(), -4);
        assert_eq!(call(61, &double(2_147_483_647.5)), (3, 0x8002_000a));
        assert_eq!((output as *const i32).read(), -4);
        assert_eq!(call(66, &[0x0000_ffff, output]), (2, 0));
        assert_eq!((output as *const i32).read(), -1);
        assert_eq!(call(80, &[4, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 4.0);
        assert_eq!(call(86, &[0x0000_ffff, output]), (2, 0));
        assert_eq!((output as *const f64).read(), -1.0);
        ((output + 2) as *mut u16).write(0xa5a5);
        assert_eq!(call(120, &[1, output]), (2, 0));
        assert_eq!((output as *const [u16; 2]).read(), [0xffff, 0xa5a5]);
        assert_eq!(call(122, &double(-0.0)), (3, 0));
        assert_eq!((output as *const [u16; 2]).read(), [0, 0xa5a5]);
        assert_eq!(call(98, &[3, output]), (2, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(134, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const u8).read(), 3);
        assert_eq!(call(225, &[3, output]), (2, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(250, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const i8).read(), 3);
        assert_eq!(call(226, &[3, output]), (2, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(263, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const u16).read(), 3);
        assert_eq!(call(227, &[3, output]), (2, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(276, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const u32).read(), 3);
        assert_eq!(call(366, &[3, 0, output]), (3, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(337, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const i64).read(), 3);
        assert_eq!(call(367, &[3, 0, output]), (3, 0));
        assert_eq!((output as *const i64).read(), 30000);
        assert_eq!(call(433, &[30_000, 0, output]), (3, 0));
        assert_eq!((output as *const u64).read(), 3);
        assert_eq!(call(88, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(89, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(90, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(91, &[3.5f32.to_bits(), output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.5);
        assert_eq!(call(221, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(222, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(223, &[3, output]), (2, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(364, &[3, 0, output]), (3, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(365, &[3, 0, output]), (3, 0));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(365, &[0, 1, output]), (3, 0x8002_000a));
        assert_eq!((output as *const f64).read(), 3.0);
        assert_eq!(call(53, &double(2.5)), (3, 0));
        assert_eq!((output as *const i16).read(), 2);
        assert_eq!(call(63, &double(2.5)), (3, 0));
        assert_eq!((output as *const i32).read(), 2);
        assert_eq!(call(73, &double(2.5)), (3, 0));
        assert_eq!((output as *const f32).read(), 2.5);
        assert_eq!(call(135, &double(2.5)), (3, 0));
        assert_eq!((output as *const u8).read(), 2);
        assert_eq!(call(249, &double(2.5)), (3, 0));
        assert_eq!((output as *const i8).read(), 2);
        assert_eq!(call(262, &double(2.5)), (3, 0));
        assert_eq!((output as *const u16).read(), 2);
        assert_eq!(call(275, &double(2.5)), (3, 0));
        assert_eq!((output as *const u32).read(), 2);
        assert_eq!(call(338, &double(2.5)), (3, 0));
        assert_eq!((output as *const i64).read(), 2);
        assert_eq!(call(434, &double(2.5)), (3, 0));
        assert_eq!((output as *const u64).read(), 2);
        assert_eq!(call(434, &double(-1.5)), (3, 0x8002_000a));
        assert_eq!((output as *const u64).read(), 2);
        assert_eq!(call(96, &[0xffff, output]), (2, 0));
        assert_eq!((output as *const f64).read(), -1.0);
        assert_eq!(call(123, &double(-1.0)), (3, 0));
        assert_eq!((output as *const i16).read(), -1);
        assert_eq!(call(123, &double(0.0)), (3, 0));
        assert_eq!((output as *const i16).read(), 0);
        assert_eq!(call(92, &double(45_000.5)), (3, 0));
        assert_eq!((output as *const f64).read(), 45_000.5);
        assert_eq!(call(92, &double(2_958_466.0)), (3, 0x8002_000a));
        assert_eq!((output as *const f64).read(), 45_000.5);
        assert_eq!(call(83, &double(-1.25)), (3, 0));
        assert_eq!((output as *const f64).read(), -1.25);
        assert_eq!(call(103, &double(45_000.5)), (3, 0));
        assert_eq!((output as *const i64).read(), 450_005_000);
        assert_eq!(call(93, &[450_005_000, 0, output]), (3, 0));
        assert_eq!((output as *const f64).read(), 45_000.5);
        assert_eq!(call(99, &[0xffff, output]), (2, 0));
        assert_eq!((output as *const i64).read(), -10_000);
        assert_eq!(call(101, &[1.25f32.to_bits(), output]), (2, 0));
        assert_eq!((output as *const i64).read(), 12_500);
        assert_eq!(call(72, &[12_500, 0, output]), (3, 0));
        assert_eq!((output as *const f32).read(), 1.25);
        assert_eq!(call(52, &[35_000, 0, output]), (3, 0));
        assert_eq!((output as *const i16).read(), 4);
        assert_eq!(call(100, &[(-42i32) as u32, output]), (2, 0));
        assert_eq!((output as *const i64).read(), -420_000);
        assert_eq!(call(102, &double(1.25)), (3, 0));
        assert_eq!((output as *const i64).read(), 12_500);
        assert_eq!(call(62, &[25_000, 0, output]), (3, 0));
        assert_eq!((output as *const i32).read(), 2);
        assert_eq!(call(82, &[12_500, 0, output]), (3, 0));
        assert_eq!((output as *const f64).read(), 1.25);
        let currency: Vec<_> = "-922337203685477.5808".encode_utf16().chain([0]).collect();
        let text = low_allocate(&allocations, currency.len() * 2);
        assert_ne!(text, 0);
        ptr::copy_nonoverlapping(currency.as_ptr(), text as *mut u16, currency.len());
        assert_eq!(call(104, &[text, 0x409, 0, output]), (4, 0));
        assert_eq!((output as *const i64).read(), i64::MIN);
        assert_eq!(call(106, &[0xffff, output]), (2, 0));
        assert_eq!((output as *const i64).read(), -10_000);
        assert_eq!(call(124, &[0, 0x8000_0000, output]), (3, 0));
        assert_eq!((output as *const u16).read(), 0xffff);
        assert_eq!(call(113, &[0, 0x8000_0000, 0x409, 0, output]), (5, 0));
        let string = (output as *const u32).read();
        assert_eq!(mead_rt::wide_to_string(string as *const u16).as_deref(), Some("-922337203685477.5808"));
        free_bstr(&allocations, string);
        assert_eq!(call(299, &[20_000, 0, 30_000, 0, output]), (5, 0));
        assert_eq!((output as *const i64).read(), 50_000);
        assert_eq!(call(305, &[20_000, 0, 30_000, 0, output]), (5, 0));
        assert_eq!((output as *const i64).read(), -10_000);
        assert_eq!(call(303, &[3, 0, 5_000, 0, output]), (5, 0));
        assert_eq!((output as *const i64).read(), 2);
        assert_eq!(call(306, &[u32::MAX, u32::MAX, output]), (3, 0));
        assert_eq!((output as *const i64).read(), 1);
        assert_eq!(call(309, &[0, 0x8000_0000, output]), (3, 0x8002_000a));
        assert_eq!((output as *const i64).read(), 1);
        assert_eq!(call(307, &[(-25_000i32) as u32, u32::MAX, output]), (3, 0));
        assert_eq!((output as *const i64).read(), -20_000);
        assert_eq!(call(308, &[(-25_000i32) as u32, u32::MAX, output]), (3, 0));
        assert_eq!((output as *const i64).read(), -30_000);
        assert_eq!(call(310, &[25_000, 0, 0, output]), (4, 0));
        assert_eq!((output as *const i64).read(), 20_000);
        assert_eq!(call(304, &[25_000, 0, 3, output]), (4, 0));
        assert_eq!((output as *const i64).read(), 75_000);
        assert_eq!(call(329, &[25_000, 0, 0, 1, output]), (5, 0));
        assert_eq!((output as *const i64).read(), 25_000i64 << 32);
        assert_eq!(call(311, &[25_000, 0, 25_001, 0]), (4, 0));
        let bits = 2.5f64.to_bits();
        assert_eq!(call(312, &[25_000, 0, bits as u32, (bits >> 32) as u32]), (4, 1));
    }
}

#[test]
fn x86_ole_file_times_use_windows_layout() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 16);
    assert_ne!(buffer, 0);
    let call = |dll: &str, name: &str, args: &[u32]| {
        assert!(DYNAMIC.contains(&(dll, name)));
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    unsafe {
        for dll in ["ole32.dll", "combase.dll"] {
            assert_eq!(call(dll, "CoFileTimeNow", &[buffer]), (1, 0));
            assert!((buffer as *const u64).read() >= 116_444_736_000_000_000);
        }
        let date = ((2024 - 1980) << 9) | (5 << 5) | 26;
        let time = (10 << 11) | (30 << 5) | 5;
        assert_eq!(call("ole32.dll", "CoDosDateTimeToFileTime", &[date, time, buffer]), (3, 1));
        assert_eq!(call("ole32.dll", "CoFileTimeToDosDateTime", &[buffer, buffer + 8, buffer + 10]), (3, 1));
        assert_eq!(((buffer + 8) as *const [u16; 2]).read(), [date as u16, time as u16]);
    }
}

#[test]
fn x86_combase_task_allocator_shares_ole32_memory() {
    let allocations = Mutex::new(Allocations::default());
    let call = |dll: &str, name: &str, args: &[u32]| {
        assert!(DYNAMIC.contains(&(dll, name)));
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (argc, buffer) = call("combase.dll", "CoTaskMemAlloc", &[4]);
    assert_eq!(argc, 1);
    assert_ne!(buffer, 0);
    unsafe { (buffer as *mut u32).write(0x1234_5678) };
    let (argc, resized) = call("ole32.dll", "CoTaskMemRealloc", &[buffer, 16]);
    assert_eq!(argc, 2);
    assert_ne!(resized, 0);
    assert_eq!(unsafe { (resized as *const u32).read() }, 0x1234_5678);
    assert_eq!(call("combase.dll", "CoTaskMemFree", &[resized]), (1, 0));
    assert!(allocations.lock().unwrap().blocks.is_empty());
}

#[test]
fn x86_propvariant_copy_keeps_independent_allocations() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 48);
    assert_ne!(source, 0);
    let dest = source + 16;
    let input = source + 32;
    for dll in ["ole32.dll", "combase.dll"] {
        assert!(DYNAMIC.contains(&(dll, "PropVariantCopy")));
        assert!(DYNAMIC.contains(&(dll, "PropVariantClear")));
        let copy = Import { dll: dll.into(), name: "PropVariantCopy".into() };
        let clear = Import { dll: dll.into(), name: "PropVariantClear".into() };
        unsafe {
            (input as *mut [u16; 3]).write([65, 0, 66]);
            let bstr = allocate_bstr(&allocations, input, 3);
            assert_ne!(bstr, 0);
            (source as *mut [u32; 4]).write([8, 0, bstr, 0]);
            assert_eq!(dispatch(&copy, &[dest, source], 0, [0; 2], &allocations), Some((2, 0)));
            let copied = ((dest + 8) as *const u32).read();
            assert_ne!(bstr, copied);
            assert_eq!(dispatch(&clear, &[source], 0, [0; 2], &allocations), Some((1, 0)));
            assert_eq!((copied as *const [u16; 4]).read(), [65, 0, 66, 0]);
            assert_eq!(dispatch(&clear, &[dest], 0, [0; 2], &allocations), Some((1, 0)));
            assert_eq!(allocations.lock().unwrap().blocks.len(), 1);
        }
    }
}

#[test]
fn x86_property_variant_string_vectors_use_guest_pointer_width() {
    let allocations = Mutex::new(Allocations::default());
    let base = low_allocate(&allocations, 160);
    assert_ne!(base, 0);
    let descriptor = base + 16;
    let values = base + 48;
    let bstr = base + 64;
    let out = base + 96;
    let count_out = base + 100;
    let import = Import { dll: "propsys.dll".into(), name: "PropVariantToStringVectorAlloc".into() };
    unsafe {
        ((bstr - 4) as *mut u32).write(6);
        (bstr as *mut [u16; 4]).write([65, 0, 66, 0]);
        (values as *mut [u32; 2]).write([bstr, 0]);
        (descriptor as *mut [u32; 6]).write([1, 4, 0, values, 2, (-3i32) as u32]);
        for kind in [0x101f, 0x1008, 0x2008] {
            let payload = if kind == 0x2008 { descriptor } else { 2 };
            (base as *mut [u32; 4]).write([kind, 0, payload, values]);
            assert_eq!(dispatch(&import, &[base, out, count_out], 0, [0; 2], &allocations), Some((3, 0)));
            assert_eq!((count_out as *const u32).read(), 2);
            let result = (out as *const u32).read();
            let [first, second] = (result as *const [u32; 2]).read();
            assert_ne!(first, bstr);
            let expected: &[u16] = if kind == 0x101f { &[65, 0] } else { &[65, 0, 66, 0] };
            assert_eq!(std::slice::from_raw_parts(first as *const u16, expected.len()), expected);
            assert_eq!((second as *const u16).read(), 0);
            let mut owned = allocations.lock().unwrap();
            for pointer in [first, second, result] {
                assert!(owned.remove(&pointer).is_some());
            }
        }
        let init = Import { dll: "propsys.dll".into(), name: "InitPropVariantFromStringVector".into() };
        let clear = Import { dll: "ole32.dll".into(), name: "PropVariantClear".into() };
        for count in [0, 2] {
            assert_eq!(dispatch(&init, &[values, count, base], 0, [0; 2], &allocations), Some((3, 0)));
            let [kind, _, recorded_count, owned] = (base as *const [u32; 4]).read();
            assert_eq!((kind, recorded_count), (0x101f, count));
            assert_ne!(owned, 0);
            let convert = Import { dll: "propsys.dll".into(), name: "PropVariantToStringAlloc".into() };
            assert_eq!(dispatch(&convert, &[base, out], 0, [0; 2], &allocations), Some((2, 0)));
            let text = (out as *const u32).read();
            assert_eq!(mead_rt::wide_to_string(text as *const u16).as_deref(),
                Some(if count == 0 { "" } else { "A; " }));
            assert!(allocations.lock().unwrap().remove(&text).is_some());
            assert_eq!(dispatch(&clear, &[base], 0, [0; 2], &allocations), Some((1, 0)));
            assert_eq!((base as *const [u32; 4]).read(), [0; 4]);
            assert_eq!(allocations.lock().unwrap().blocks.len(), 1);
        }
        let format = Import { dll: "propsys.dll".into(), name: "PSFormatForDisplay".into() };
        let format_alloc = Import { dll: "propsys.dll".into(), name: "PSFormatForDisplayAlloc".into() };
        let key = base + 120;
        let field: Vec<u16> = "System.FileName".encode_utf16().chain([0]).collect();
        assert_eq!(mead_winapi::ole::PSGetPropertyKeyFromName(field.as_ptr(), key as *mut u8), 0);
        (base as *mut [u32; 4]).write([31, 0, bstr, u32::MAX]);
        assert_eq!(dispatch(&format, &[key, base, 0, out, 1], 0, [0; 2], &allocations), Some((5, 0x8007_007a)));
        assert_eq!((out as *const u16).read(), 0);
        assert_eq!(dispatch(&format, &[key, base, 0, out, 2], 0, [0; 2], &allocations), Some((5, 0)));
        assert_eq!(mead_rt::wide_to_string(out as *const u16).as_deref(), Some("A"));
        assert_eq!(dispatch(&format_alloc, &[key, base, 1, out], 0, [0; 2], &allocations), Some((4, 0)));
        let allocated = (out as *const u32).read();
        assert_eq!(mead_rt::wide_to_string(allocated as *const u16).as_deref(), Some("File name: A"));
        assert!(allocations.lock().unwrap().remove(&allocated).is_some());
    }
}

unsafe fn format_message32(allocations: &Mutex<Allocations>, a: &[u32], wide: bool) -> u32 {
    let [flags, source, message_id, _, output, count, arguments] =
        <[u32; 7]>::try_from(&a[..7]).unwrap();
    if output == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let allocate = flags & k::FORMAT_MESSAGE_ALLOCATE_BUFFER != 0;
    if allocate {
        unsafe { (output as *mut u32).write_unaligned(0) };
    }
    let render_flags = if arguments == 0 {
        flags | k::FORMAT_MESSAGE_IGNORE_INSERTS
    } else {
        flags
    };
    let argument = |index: usize| unsafe {
        let arguments = arguments as *const u32;
        let array = if arguments.is_null() || flags & k::FORMAT_MESSAGE_ARGUMENT_ARRAY != 0 {
            arguments
        } else {
            arguments.read_unaligned() as *const u32
        };
        (!array.is_null()).then(|| array.add(index).read_unaligned() as usize)
    };
    let bytes = unsafe {
        if wide {
            k::format_message_wide(render_flags, source as *const u8, message_id, argument)
                .into_iter().flat_map(u16::to_le_bytes).collect()
        } else {
            k::format_message_ansi(render_flags, source as *const u8, message_id, argument)
        }
    };
    let unit_size = if wide { 2 } else { 1 };
    let length = bytes.len() / unit_size;
    let needed = length + 1;
    let buffer = if allocate {
        let Some(bytes) = needed.max(count as usize).checked_mul(unit_size) else {
            mead_rt::set_guest_last_error(8);
            return 0;
        };
        let buffer = low_allocate(allocations, bytes);
        if buffer == 0 {
            mead_rt::set_guest_last_error(8);
            return 0;
        }
        unsafe { (output as *mut u32).write_unaligned(buffer) };
        buffer
    } else if (count as usize) < needed {
        mead_rt::set_guest_last_error(122);
        return 0;
    } else {
        output
    };
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, bytes.len());
        ptr::write_bytes((buffer as *mut u8).add(bytes.len()), 0, unit_size);
    }
    length as u32
}

unsafe fn command_line_to_argv(allocations: &Mutex<Allocations>, line: u32, count: u32) -> u32 {
    if line == 0 || count == 0 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let line = line as *const u16;
    let len = unsafe { k::lstrlenW(line) } as usize;
    let args = mead_winapi::shell32::command_line_arguments(unsafe {
        std::slice::from_raw_parts(line, len)
    });
    let pointer_bytes = (args.len() + 1) * 4;
    let string_bytes = args.iter().map(|arg| (arg.len() + 1) * 2).sum::<usize>();
    let base = low_allocate(allocations, pointer_bytes + string_bytes);
    unsafe { (count as *mut u32).write_unaligned(0) };
    if base == 0 {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    let argv = base as *mut u32;
    let mut text = (base as usize + pointer_bytes) as *mut u16;
    for (index, arg) in args.iter().enumerate() {
        unsafe {
            argv.add(index).write(text as u32);
            ptr::copy_nonoverlapping(arg.as_ptr(), text, arg.len());
            text.add(arg.len()).write(0);
            text = text.add(arg.len() + 1);
        }
    }
    unsafe {
        argv.add(args.len()).write(0);
        (count as *mut u32).write_unaligned(args.len() as u32);
    }
    base
}

unsafe fn allocate_bstr(allocations: &Mutex<Allocations>, source: u32, units: u32) -> u32 {
    let Some(bytes) = units.checked_mul(2) else {
        return 0;
    };
    unsafe { allocate_bstr_bytes(allocations, source, bytes) }
}

unsafe fn allocate_bstr_bytes(allocations: &Mutex<Allocations>, source: u32, bytes: u32) -> u32 {
    if bytes > u32::MAX - 6 {
        return 0;
    }
    let base = low_allocate(allocations, bytes as usize + 6);
    if base == 0 {
        return 0;
    }
    let address = base + 4;
    unsafe {
        (base as *mut u32).write_unaligned(bytes);
        if source != 0 {
            ptr::copy_nonoverlapping(source as *const u8, address as *mut u8, bytes as usize);
        }
    }
    address
}

unsafe fn concatenate_guest_bstr(allocations: &Mutex<Allocations>, left: u32, right: u32, output: u32) -> u32 {
    if output == 0 {
        return 0x8007_0057;
    }
    let size = |address| if address == 0 { 0 } else {
        unsafe { ((address - 4) as *const u32).read_unaligned() }
    };
    let left_bytes = size(left);
    let right_bytes = size(right);
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    let Some(total) = left_bytes.checked_add(right_bytes) else { return 0x8007_000e; };
    let result = unsafe { allocate_bstr_bytes(allocations, 0, total) };
    if result == 0 {
        return 0x8007_000e;
    }
    unsafe {
        if left_bytes != 0 {
            ptr::copy_nonoverlapping(left as *const u8, result as *mut u8, left_bytes as usize);
        }
        if right_bytes != 0 {
            ptr::copy_nonoverlapping(right as *const u8, (result + left_bytes) as *mut u8, right_bytes as usize);
        }
        output.write_unaligned(result);
    }
    0
}

fn low_reallocate(allocations: &Mutex<Allocations>, base: u32, size: usize, flags: u32) -> u32 {
    reallocate_heap(allocations, X86_PROCESS_HEAP, base, size, flags)
}

fn reallocate_heap(allocations: &Mutex<Allocations>, heap: u32, base: u32, size: usize, flags: u32) -> u32 {
    const ZERO_MEMORY: u32 = 8;
    const IN_PLACE_ONLY: u32 = 0x10;

    let mut allocations = allocations.lock().unwrap();
    let Some(old) = allocations.get_heap(heap, base) else {
        return 0;
    };
    if !allocations.heap_can_resize(heap, old.requested.max(1), size) {
        return 0;
    }
    let old = allocations.blocks.get_mut(&base).unwrap();
    if size <= old.mapping.size() {
        if flags & ZERO_MEMORY != 0 && size > old.requested {
            unsafe { old.mapping.as_mut_ptr().add(old.requested).write_bytes(0, size - old.requested) };
        }
        old.requested = size;
        return base;
    }
    if flags & IN_PLACE_ONLY != 0 {
        return 0;
    }
    let Ok(mut mapping) = ExecutableMapping::allocate_x86(size, 0) else {
        return 0;
    };
    unsafe { ptr::copy_nonoverlapping(old.mapping.as_mut_ptr(), mapping.as_mut_ptr(), old.requested) };
    let address = mapping.base() as u32;
    allocations.remove_heap(heap, base);
    allocations.insert_heap(address, mapping, size, heap);
    address
}

#[cfg(test)]
mod local_memory_tests {
    use super::*;

    #[test]
    fn x86_private_heaps_own_their_blocks_and_release_them_on_destroy() {
        let allocations = Mutex::new(Allocations::default());
        let call = |name: &str, args: &[u32]| {
            let import = Import { dll: "kernel32.dll".into(), name: name.into() };
            unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap().1
        };
        let first = call("HeapCreate", &[0, 0, 64]);
        let second = call("HeapCreate", &[0, 0, 0]);
        assert_ne!(first, 0);
        assert_ne!(second, first);
        assert_eq!(call("GetProcessHeaps", &[0, 0]), 3);
        let list = low_allocate(&allocations, 8);
        assert_ne!(list, 0);
        assert_eq!(call("GetProcessHeaps", &[1, list]), 3);
        assert_eq!(unsafe { (list as *const u32).read() }, X86_PROCESS_HEAP);
        assert_eq!(call("HeapQueryInformation", &[first, 0, list, 4, list + 4]), 1);
        assert_eq!(unsafe { (list as *const [u32; 2]).read() }, [0, 4]);
        assert_eq!(call("HeapValidate", &[first, 0, 0]), 1);
        let block = call("HeapAlloc", &[first, 8, 15]);
        assert_ne!(block, 0);
        unsafe { (block as *mut u8).write(0xab) };
        assert_eq!(call("HeapValidate", &[first, 0, block]), 1);
        assert_eq!(call("HeapValidate", &[second, 0, block]), 0);
        assert_eq!(call("HeapSize", &[second, 0, block]), u32::MAX);
        assert_eq!(call("HeapFree", &[second, 0, block]), 0);
        assert_eq!(call("HeapReAlloc", &[first, 8, block, 65]), 0);
        assert_eq!(call("HeapSize", &[first, 0, block]), 15);
        assert_eq!(call("HeapReAlloc", &[first, 8, block, 64]), block);
        assert_eq!(unsafe { (block as *const u8).read() }, 0xab);
        assert_eq!(unsafe { ((block + 63) as *const u8).read() }, 0);
        assert_eq!(call("HeapDestroy", &[X86_PROCESS_HEAP]), 0);
        assert_eq!(call("HeapDestroy", &[first]), 1);
        assert!(!allocations.lock().unwrap().range_for(block, 1));
        assert_eq!(call("HeapAlloc", &[first, 0, 1]), 0);
        assert_ne!(call("HeapAlloc", &[second, 0, 1]), 0);
        assert_eq!(call("HeapDestroy", &[second]), 1);
    }

    #[test]
    fn x86_path_alloc_combine_writes_only_a_32_bit_pointer() {
        let allocations = Mutex::new(Allocations::default());
        let wide = |text: &str| {
            let units: Vec<_> = text.encode_utf16().chain([0]).collect();
            let address = low_allocate(&allocations, units.len() * 2);
            assert_ne!(address, 0);
            unsafe { (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len()) };
            address
        };
        let base = wide(r"C:\folder");
        let file = wide(r"..\file");
        let output = low_allocate(&allocations, 8);
        assert_ne!(output, 0);
        unsafe { (output as *mut [u32; 2]).write_unaligned([0, u32::MAX]) };
        let import = Import { dll: "pathcch.dll".into(), name: "PathAllocCombine".into() };
        let call = |import, arguments: &[u32]| unsafe { dispatch(import, arguments, 0, [0; 2], &allocations) };
        assert_eq!(call(&import, &[base, file, 0, output]), Some((4, 0)));
        let [address, sentinel] = unsafe { (output as *const [u32; 2]).read_unaligned() };
        assert_eq!(sentinel, u32::MAX);
        assert_eq!(unsafe { mead_rt::wide_to_string(address as *const u16) }.as_deref(), Some(r"C:\file"));
        let free = Import { dll: "kernel32.dll".into(), name: "LocalFree".into() };
        assert_eq!(call(&free, &[address]), Some((1, 0)));
        assert!(allocations.lock().unwrap().get(&address).is_none());
        assert_eq!(call(&import, &[0, 0, 0, output]), Some((4, 0x8007_0057)));
        assert_eq!(unsafe { (output as *const [u32; 2]).read_unaligned() }, [0, u32::MAX]);
    }

    #[test]
    fn x86_allocated_file_url_path_can_be_freed() {
        let allocations = Mutex::new(Allocations::default());
        let url: Vec<u16> = "file:///C:/foo%20bar\0".encode_utf16().collect();
        let input = low_allocate(&allocations, std::mem::size_of_val(url.as_slice()));
        let output = low_allocate(&allocations, 4);
        assert_ne!(input, 0);
        assert_ne!(output, 0);
        unsafe { (input as *mut u16).copy_from_nonoverlapping(url.as_ptr(), url.len()) };
        let import = Import { dll: "shlwapi.dll".into(), name: "PathCreateFromUrlAlloc".into() };
        assert_eq!(unsafe { dispatch(&import, &[input, output, 0], 0, [0; 2], &allocations) }, Some((3, 0)));
        let path = unsafe { (output as *const u32).read_unaligned() };
        assert_eq!(unsafe { mead_rt::wide_to_string(path as *const u16) }.as_deref(), Some(r"C:\foo bar"));
        let free = Import { dll: "kernel32.dll".into(), name: "LocalFree".into() };
        assert_eq!(unsafe { dispatch(&free, &[path], 0, [0; 2], &allocations) }, Some((1, 0)));
        assert!(allocations.lock().unwrap().get(&path).is_none());
    }

    #[test]
    fn x86_local_memory_adapters_keep_low_addresses_and_report_fixed_lock_state() {
        let allocations = Mutex::new(Allocations::default());
        let call = |name: &str, arguments: &[u32]| {
            let import = Import { dll: "kernel32.dll".into(), name: name.into() };
            unsafe { dispatch(&import, arguments, 0, [0; 2], &allocations) }.unwrap()
        };
        let (_, pointer) = call("LocalAlloc", &[0, 4]);
        assert_ne!(pointer, 0);
        unsafe { (pointer as *mut u32).write_unaligned(0x4433_2211) };
        assert_eq!(call("LocalLock", &[pointer]), (1, pointer));
        assert_eq!(call("LocalUnlock", &[pointer]), (1, 0));
        assert_eq!(mead_rt::guest_last_error(), 158);
        assert_eq!(call("LocalSize", &[pointer]), (1, 4));
        assert_eq!(call("LocalReAlloc", &[pointer, 2, 0]), (3, pointer));
        let (count, grown) = call("LocalReAlloc", &[pointer, 8192, 0x42]);
        assert_eq!(count, 3);
        assert_ne!(grown, 0);
        assert_eq!(call("LocalSize", &[grown]), (1, 8192));
        assert_eq!(unsafe { (grown as *const u32).read_unaligned() }, 0x2211);
        assert_eq!(call("LocalFree", &[grown]), (1, 0));
        assert_eq!(call("LocalLock", &[grown]), (1, 0));
        assert_eq!(mead_rt::guest_last_error(), 6);
    }
}

fn free_bstr(allocations: &Mutex<Allocations>, address: u32) {
    if let Some(base) = address.checked_sub(4) {
        allocations.lock().unwrap().remove(&base);
    }
}

unsafe fn shell_execute32(address: u32) -> u32 {
    const SHELL_EXECUTE_INFO_SIZE: u32 = 60;
    if address == 0 || unsafe { (address as *const u32).read_unaligned() } < SHELL_EXECUTE_INFO_SIZE
    {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let info = address as *mut u32;
    let [_, mask, _, verb, file, parameters, directory, _, _, _, _, _, _, _, _] =
        unsafe { info.cast::<[u32; 15]>().read_unaligned() };
    let mut wide = [0u64; 14];
    wide[0] = 112 | (u64::from(mask) << 32);
    wide[2..6].copy_from_slice(&[verb, file, parameters, directory].map(u64::from));
    let result = unsafe { mead_winapi::shell32::ShellExecuteExW(wide.as_mut_ptr().cast()) };
    unsafe {
        info.add(8).write_unaligned(wide[7] as u32);
        info.add(14).write_unaligned(wide[13] as u32);
    }
    result as u32
}

fn widen_message(message: [u32; 8]) -> [u64; 6] {
    [
                    u64::from(message[0]),
                    u64::from(message[1]),
                    u64::from(message[2]),
                    message[3] as i32 as i64 as u64,
                    u64::from(message[4]) | (u64::from(message[5]) << 32),
                    u64::from(message[6]) | (u64::from(message[7]) << 32),
                ]
}

fn builtin_class32(name: u32) -> bool {
    let Some(name) = (unsafe { mead_rt::wide_to_string(name as *const u16) }) else {
        return false;
    };
    ["Button", "Static", "Edit", "ListBox", "ComboBox", "ScrollBar"]
        .iter().any(|class| name.eq_ignore_ascii_case(class))
}

fn x86_handle(handle: u32) -> usize {
    (handle as i32 as isize) as usize
}

fn write_file_status32(address: u32, status: [usize; 2]) {
    if address != 0 {
        let guest = address as *mut u32;
        unsafe {
            guest.write_unaligned(status[0] as u32);
            guest.add(1).write_unaligned(status[1] as u32);
        }
    }
}

#[cfg(test)]
#[test]
fn x86_ntdll_critical_sections_interoperate_with_kernel32() {
    let allocations = Mutex::new(Allocations::default());
    let cs = low_allocate(&allocations, 24);
    assert_ne!(cs, 0);
    let call = |dll: &str, name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let nt = "ntdll.dll";
    let win = "kernel32.dll";
    assert_eq!(call(nt, "RtlInitializeCriticalSectionEx", &[cs, 400, 0]), (3, 0));
    let fields = unsafe { (cs as *const [u32; 6]).read() };
    assert_eq!(&fields[..5], &[0, u32::MAX, 0, 0, 0]);
    assert!(fields[5] == 0 || fields[5] == 400);
    assert_eq!(call(nt, "RtlSetCriticalSectionSpinCount", &[cs, 200]), (2, fields[5]));
    assert_eq!(call(win, "SetCriticalSectionSpinCount", &[cs, 0]), (2, fields[5] / 2));
    assert_eq!(call(nt, "RtlIsCriticalSectionLocked", &[cs]), (1, 0));
    assert_eq!(call(nt, "RtlEnterCriticalSection", &[cs]), (1, 0));
    assert_eq!(call(nt, "RtlIsCriticalSectionLockedByThread", &[cs]), (1, 1));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(call(nt, "RtlIsCriticalSectionLocked", &[cs]), (1, 1));
            assert_eq!(call(nt, "RtlIsCriticalSectionLockedByThread", &[cs]), (1, 0));
        }).join().unwrap();
    });
    assert_eq!(call(win, "TryEnterCriticalSection", &[cs]), (1, 1));
    assert_eq!(call(nt, "RtlLeaveCriticalSection", &[cs]), (1, 0));
    assert_eq!(call(nt, "RtlIsCriticalSectionLockedByThread", &[cs]), (1, 1));
    assert_eq!(call(win, "LeaveCriticalSection", &[cs]), (1, 0));
    assert_eq!(call(nt, "RtlIsCriticalSectionLocked", &[cs]), (1, 0));
    assert_eq!(call(nt, "RtlDeleteCriticalSection", &[cs]), (1, 0));
}

#[cfg(test)]
#[test]
fn x86_condition_variable_timeout_preserves_guest_layout_and_last_error() {
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 64);
    assert_ne!(scratch, 0);
    let (condition, lock, deadline) = (scratch + 4, scratch + 16, scratch + 48);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    unsafe {
        (condition as *mut [u32; 2]).write([u32::MAX, 0x1234_5678]);
        (deadline as *mut i64).write(0);
    }
    assert_eq!(call("RtlInitializeConditionVariable", &[condition]), (1, 0));
    assert_eq!(unsafe { (condition as *const [u32; 2]).read() }, [0, 0x1234_5678]);
    assert_eq!(call("RtlInitializeCriticalSection", &[lock]), (1, 0));
    assert_eq!(call("RtlEnterCriticalSection", &[lock]), (1, 0));
    mead_rt::set_guest_last_error(42);
    assert_eq!(call("RtlSleepConditionVariableCS", &[condition, lock, deadline]), (3, 0x102));
    assert_eq!(mead_rt::guest_last_error(), 42);
    let acquired = std::thread::spawn(move || k::TryEnterCriticalSection(lock as *mut u8))
        .join().unwrap();
    assert_eq!(acquired, 0);
    assert_eq!(call("RtlLeaveCriticalSection", &[lock]), (1, 0));
    assert_eq!(call("RtlDeleteCriticalSection", &[lock]), (1, 0));

    let srw = scratch + 20;
    unsafe { (srw as *mut [u32; 2]).write([u32::MAX, 0x8765_4321]) };
    assert_eq!(call("RtlInitializeSRWLock", &[srw]), (1, 0));
    assert_eq!(call("RtlAcquireSRWLockShared", &[srw]), (1, 0));
    assert_eq!(call("RtlTryAcquireSRWLockExclusive", &[srw]), (1, 0));
    assert_eq!(call("RtlSleepConditionVariableSRW", &[condition, srw, deadline, 1]), (4, 0x102));
    assert_eq!(mead_rt::guest_last_error(), 42);
    assert_eq!(unsafe { (srw as *const [u32; 2]).read() }, [1, 0x8765_4321]);
    assert_eq!(call("RtlReleaseSRWLockShared", &[srw]), (1, 0));
    assert_eq!(call("RtlTryAcquireSRWLockExclusive", &[srw]), (1, 1));
    assert_eq!(unsafe { (srw as *const [u32; 2]).read() }, [u32::MAX, 0x8765_4321]);
    assert_eq!(call("RtlReleaseSRWLockExclusive", &[srw]), (1, 0));
}

#[cfg(test)]
#[test]
fn x86_run_once_and_init_once_share_context_and_allow_retry() {
    let allocations = Mutex::new(Allocations::default());
    let once = low_allocate(&allocations, 24);
    assert_ne!(once, 0);
    let (pending, context) = (once + 8, once + 12);
    let call = |dll: &str, name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let nt = "ntdll.dll";
    let win = "kernel32.dll";
    unsafe { (once as *mut [u32; 2]).write([u32::MAX, 0x1234_5678]) };
    assert_eq!(call(nt, "RtlRunOnceInitialize", &[once]), (1, 0));
    assert_eq!(call(nt, "RtlRunOnceBeginInitialize", &[once, 0, context]), (3, 0x103));
    assert_eq!(call(nt, "RtlRunOnceComplete", &[once, 4, 0]), (3, 0));
    assert_eq!(call(win, "InitOnceBeginInitialize", &[once, 0, pending, context]), (4, 1));
    assert_eq!(unsafe { (pending as *const u32).read() }, 1);
    assert_eq!(call(win, "InitOnceComplete", &[once, 0, 0x4000]), (3, 1));
    assert_eq!(call(nt, "RtlRunOnceBeginInitialize", &[once, 1, context]), (3, 0));
    assert_eq!(unsafe { (context as *const u32).read() }, 0x4000);
    assert_eq!(unsafe { (once as *const [u32; 2]).read() }, [0x4002, 0x1234_5678]);
}

#[cfg(test)]
#[test]
fn x86_etw_adapters_share_registration_across_dlls() {
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 48);
    assert_ne!(scratch, 0);
    let call = |dll: &str, name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let output = scratch + 17;
    assert_eq!(call("ntdll.dll", "EtwEventRegister", &[scratch, 0, 0, output]), (4, 0));
    let [low, high] = unsafe { (output as *const [u32; 2]).read_unaligned() };
    assert_ne!([low, high], [0, 0]);
    assert_eq!(
        call("api-ms-win-eventing-provider-l1-1-0.dll", "EventWriteTransfer", &[low, high, scratch, 0, 0, 0, 0]),
        (7, 0)
    );
    assert_eq!(call("ntdll.dll", "EtwEventActivityIdControl", &[5, scratch + 32]), (2, 0));
    assert_eq!(call("advapi32.dll", "EventActivityIdControl", &[1, scratch + 32]), (2, 0));
    let activity = unsafe { ((scratch + 32) as *const u128).read_unaligned() };
    assert_ne!(activity, 0);
    unsafe { ((scratch + 28) as *mut [u16; 2]).write_unaligned([65, 0]) };
    assert_eq!(call("sechost.dll", "EventWriteString", &[low, high, 4, 0, 1, scratch + 28]), (6, 0));
    assert_eq!(call("advapi32.dll", "EventSetInformation", &[low, high, 0, 0, 0]), (5, 0));
    assert_eq!(call("ntdll.dll", "EtwEventWriteEx", &[low, high, scratch, 1, 0, 2, 0, 0, 0, 0]), (10, 0));
    assert_eq!(call("advapi32.dll", "EventWriteEx", &[low, high, scratch, 0, 0, 0x8000, 0, 0, 0, 0]), (10, 87));
    assert_eq!(call("advapi32.dll", "EventUnregister", &[low, high]), (2, 0));
    assert_eq!(call("ntdll.dll", "EtwEventWrite", &[low, high, scratch, 0, 0]), (5, 6));
}

#[cfg(test)]
#[test]
fn x86_nt_clock_queries_share_kernel32_clock_units() {
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 32);
    assert_ne!(scratch, 0);
    let call = |dll: &str, name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (counter, frequency) = (scratch + 1, scratch + 9);
    let nt = "ntdll.dll";
    let win = "kernel32.dll";
    let read = |address| unsafe { (address as *const i64).read_unaligned() };
    assert_eq!(call(nt, "NtQueryPerformanceCounter", &[counter, frequency]), (2, 0));
    let previous = read(counter);
    assert_eq!(call(win, "QueryPerformanceFrequency", &[scratch + 24]), (1, 1));
    assert_eq!(read(frequency), read(scratch + 24));
    assert_eq!(call(nt, "NtQueryPerformanceCounter", &[counter, 0]), (2, 0));
    assert!(read(counter) >= previous);
    assert_eq!(call(nt, "NtQueryPerformanceCounter", &[0, 0]), (2, 0xc000_0005));
    let before = mead_winapi::ntdll::RtlGetSystemTimePrecise();
    assert_eq!(call(nt, "NtQuerySystemTime", &[counter]), (1, 0));
    let after = mead_winapi::ntdll::RtlGetSystemTimePrecise();
    assert!((before..=after).contains(&(read(counter) as u64)));
}

#[cfg(test)]
#[test]
fn x86_rtl_bitmaps_handle_word_boundaries_and_padding() {
    let allocations = Mutex::new(Allocations::default());
    let header = low_allocate(&allocations, 40);
    assert_ne!(header, 0);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    assert_eq!(call("RtlInitializeBitMap", &[header, header + 8, 37]), (3, 0));
    assert_eq!(call("RtlSetBits", &[header, 30, 5]), (3, 0));
    assert_eq!(call("RtlAreBitsSet", &[header, 31, 4]), (3, 1));
    assert_eq!(call("RtlClearBits", &[header, 31, 2]), (3, 0));
    assert_eq!(call("RtlAreBitsClear", &[header, 31, 2]), (3, 1));
    assert_eq!(call("RtlNumberOfSetBits", &[header]), (1, 3));
    assert_eq!(call("RtlSetAllBits", &[header]), (1, 0));
    assert_eq!(call("RtlNumberOfSetBits", &[header]), (1, 37));
    assert_eq!(call("RtlClearAllBits", &[header]), (1, 0));
    assert_eq!(call("RtlNumberOfClearBits", &[header]), (1, 37));
    assert_eq!(call("RtlFindClearBitsAndSet", &[header, 6, 29]), (3, 29));
    assert_eq!(call("RtlFindSetBits", &[header, 6, 30]), (3, 29));
    assert_eq!(call("RtlFindSetBitsAndClear", &[header, 6, u32::MAX]), (3, 29));
    assert_eq!(call("RtlFindSetBits", &[header, 1, 0]), (3, u32::MAX));
    assert_eq!(call("RtlFindClearBits", &[header, 38, 0]), (3, u32::MAX));
    let position = header + 16;
    assert_eq!(call("RtlSetBits", &[header, 7, 4]), (3, 0));
    assert_eq!(call("RtlSetBits", &[header, 30, 5]), (3, 0));
    assert_eq!(call("RtlFindNextForwardRunSet", &[header, 8, position]), (3, 3));
    assert_eq!(unsafe { (position as *const u32).read() }, 8);
    assert_eq!(call("RtlFindNextForwardRunClear", &[header, 34, position]), (3, 2));
    assert_eq!(unsafe { (position as *const u32).read() }, 35);
    assert_eq!(call("RtlFindLongestRunSet", &[header, position]), (2, 5));
    assert_eq!(unsafe { (position as *const u32).read() }, 30);
    assert_eq!(call("RtlFindLongestRunClear", &[header, position]), (2, 19));
    assert_eq!(unsafe { (position as *const u32).read() }, 11);
    assert_eq!(call("RtlFindLastBackwardRunSet", &[header, 33, position]), (3, 4));
    assert_eq!(unsafe { (position as *const u32).read() }, 30);
    assert_eq!(call("RtlFindLastBackwardRunClear", &[header, 32, position]), (3, 19));
    assert_eq!(unsafe { (position as *const u32).read() }, 11);
    assert_eq!(call("RtlFindClearRuns", &[header, position, 2, 1]), (4, 2));
    assert_eq!(unsafe { (position as *const [[u32; 2]; 2]).read() }, [[11, 19], [0, 7]]);
    assert_eq!(call("RtlFindSetRuns", &[header, position, 2, 0]), (4, 2));
    assert_eq!(unsafe { (position as *const [[u32; 2]; 2]).read() }, [[7, 4], [30, 5]]);
}

#[cfg(test)]
#[test]
fn x86_rtl_memory_helpers_count_prefix_and_preserve_partial_words() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 32);
    assert_ne!(buffer, 0);
    let left = buffer + 1;
    let right = buffer + 17;
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    assert_eq!(call("RtlAreAllAccessesGranted", &[0x8000_0001, 0x8000_0001]), (2, 1));
    assert_eq!(call("RtlAreAllAccessesGranted", &[1, 3]), (2, 0));
    assert_eq!(call("RtlAreAllAccessesGranted", &[0, 0]), (2, 1));
    assert_eq!(call("RtlAreAnyAccessesGranted", &[1, 3]), (2, 1));
    assert_eq!(call("RtlAreAnyAccessesGranted", &[1, 0]), (2, 0));
    let seed = low_allocate(&allocations, 4);
    assert_ne!(seed, 0);
    assert_eq!(call("RtlUniform", &[seed]), (1, 0x7fff_ffc3));
    assert_eq!(call("RtlUniform", &[seed]), (1, 1020));
    assert_eq!(unsafe { (seed as *const u32).read() }, 1020);
    unsafe { (seed as *mut u32).write(u32::MAX) };
    assert_eq!(call("RtlUniform", &[seed]), (1, 0x7fff_ffb1));
    let crc_input = low_allocate(&allocations, 9);
    assert_ne!(crc_input, 0);
    unsafe { (crc_input as *mut [u8; 9]).write(*b"123456789") };
    assert_eq!(call("RtlComputeCrc32", &[0, crc_input, 9]), (3, 0xcbf4_3926));
    let (_, prefix_checksum) = call("RtlComputeCrc32", &[0, crc_input, 4]);
    assert_eq!(call("RtlComputeCrc32", &[prefix_checksum, crc_input + 4, 5]), (3, 0xcbf4_3926));
    assert_eq!(call("RtlComputeCrc32", &[prefix_checksum, 0, 0]), (3, prefix_checksum));
    let mapping = low_allocate(&allocations, 20);
    assert_ne!(mapping, 0);
    unsafe { (mapping as *mut [u32; 5]).write([0x8000_0100, 1, 2, 4, 8]) };
    assert_eq!(call("RtlMapGenericMask", &[mapping, mapping + 4]), (2, 0));
    assert_eq!(unsafe { (mapping as *const u32).read() }, 0x101);
    assert_eq!(call("RtlFindLeastSignificantBit", &[0, 8]), (2, 35));
    assert_eq!(call("RtlFindMostSignificantBit", &[1, 0x8000_0000]), (2, 63));
    for name in ["RtlFindLeastSignificantBit", "RtlFindMostSignificantBit"] {
        assert_eq!(call(name, &[0, 0]), (2, u32::MAX));
    }
    let pattern = 0x0102_0304;
    assert_eq!(call("RtlFillMemoryUlong", &[left, 11, pattern]), (3, 0));
    assert_eq!(call("RtlFillMemoryUlong", &[right, 4, pattern]), (3, 0));
    assert_eq!(call("RtlCompareMemory", &[left, right, 11]), (3, 4));
    assert_eq!(call("RtlCompareMemoryUlong", &[left, 11, pattern]), (3, 8));
    assert_eq!(call("RtlCompareMemoryUlong", &[left, 12, pattern]), (3, 8));
    assert_eq!(unsafe { ((left + 8) as *const [u8; 3]).read() }, [0; 3]);
    assert_eq!(call("RtlCompareMemory", &[0, 0, 0]), (3, 0));
    let source = low_allocate(&allocations, 24);
    let destination = low_allocate(&allocations, 24);
    assert_ne!(source, 0);
    assert_ne!(destination, 0);
    let entries = [[0x1234, 0xffff_ffff, 2], [0x5678, 7, 0x8000_0000]];
    unsafe { (source as *mut [[u32; 3]; 2]).write(entries) };
    assert_eq!(call("RtlEqualLuid", &[source, source + 12]), (2, 0));
    assert_eq!(call("RtlCopyLuid", &[destination, source]), (2, 0));
    assert_eq!(call("RtlEqualLuid", &[destination, source]), (2, 1));
    assert_eq!(call("RtlCopyLuidAndAttributesArray", &[2, source, destination]), (3, 0));
    assert_eq!(unsafe { (destination as *const [[u32; 3]; 2]).read() }, entries);
    assert_eq!(call("RtlCopyLuidAndAttributesArray", &[0, 0, 0]), (3, 0));
    unsafe { (source as *mut [u8; 6]).write([0, 0, 0, 0, 0, 5]) };
    assert_eq!(call("RtlInitializeSid", &[destination, source, 2]), (3, 0));
    assert_eq!(call("RtlLengthRequiredSid", &[2]), (1, 16));
    assert_eq!(call("RtlLengthSid", &[destination]), (1, 16));
    assert_eq!(call("RtlValidSid", &[destination]), (1, 1));
    assert_eq!(call("RtlIdentifierAuthoritySid", &[destination]), (1, destination + 2));
    assert_eq!(call("RtlSubAuthorityCountSid", &[destination]), (1, destination + 1));
    assert_eq!(call("RtlSubAuthoritySid", &[destination, 1]), (2, destination + 12));
    assert_eq!(call("RtlCopySid", &[15, source, destination]), (3, 0xc000_0023));
    assert_eq!(call("RtlCopySid", &[16, source, destination]), (3, 0));
    assert_eq!(call("RtlEqualSid", &[source, destination]), (2, 1));
    unsafe { ((source + 12) as *mut u32).write(42) };
    assert_eq!(call("RtlEqualSid", &[source, destination]), (2, 0));
    assert_eq!(call("RtlEqualPrefixSid", &[source, destination]), (2, 1));
    unsafe { ((destination + 20) as *mut u32).write(0xfeed_beef) };
    assert_eq!(call("RtlCreateSecurityDescriptor", &[destination, 2]), (2, 0xc000_0058));
    assert_eq!(call("RtlCreateSecurityDescriptor", &[destination, 1]), (2, 0));
    assert_eq!(unsafe { ((destination + 20) as *const u32).read() }, 0xfeed_beef);
    assert_eq!(call("RtlValidSecurityDescriptor", &[destination]), (1, 1));
    assert_eq!(call("RtlLengthSecurityDescriptor", &[destination]), (1, 20));
    unsafe { ((destination + 4) as *mut u32).write(source) };
    assert_eq!(call("RtlLengthSecurityDescriptor", &[destination]), (1, 36));
    assert_eq!(call("RtlGetControlSecurityDescriptor", &[destination, source + 16, source + 20]), (3, 0));
    assert_eq!(unsafe { ((source + 16) as *const u16).read() }, 0);
    assert_eq!(unsafe { ((source + 20) as *const u32).read() }, 1);
    let present = source + 20;
    let component = source + 16;
    let defaulted = source + 21;
    assert_eq!(call("RtlSetOwnerSecurityDescriptor", &[destination, source, 1]), (3, 0));
    assert_eq!(call("RtlSetGroupSecurityDescriptor", &[destination, source, 0]), (3, 0));
    assert_eq!(call("RtlSetDaclSecurityDescriptor", &[destination, 1, 0, 1]), (4, 0));
    assert_eq!(call("RtlGetOwnerSecurityDescriptor", &[destination, component, defaulted]), (3, 0));
    assert_eq!(unsafe { (component as *const u32).read() }, source);
    assert_eq!(unsafe { (defaulted as *const u8).read() }, 1);
    assert_eq!(call("RtlGetDaclSecurityDescriptor", &[destination, present, component, defaulted]), (4, 0));
    assert_eq!(unsafe { (component as *const u32).read() }, 0);
    assert_eq!(unsafe { (present as *const [u8; 2]).read() }, [1, 1]);
    assert_eq!(call("RtlGetSaclSecurityDescriptor", &[destination, present, component, defaulted]), (4, 0));
    assert_eq!(unsafe { (present as *const [u8; 2]).read() }, [0, 0]);
    assert_eq!(call("RtlSetDaclSecurityDescriptor", &[destination, 0, source, 0]), (4, 0));
    assert_eq!(call("RtlGetDaclSecurityDescriptor", &[destination, present, component, defaulted]), (4, 0));
    assert_eq!(unsafe { (present as *const [u8; 2]).read() }, [0, 0]);
    assert_eq!(call("RtlSetSaclSecurityDescriptor", &[destination, 1, 0, 0]), (4, 0));
    assert_eq!(call("RtlGetSaclSecurityDescriptor", &[destination, present, component, defaulted]), (4, 0));
    assert_eq!(unsafe { (present as *const [u8; 2]).read() }, [1, 0]);
    assert_eq!(call("RtlSetGroupSecurityDescriptor", &[destination, 0, 0]), (3, 0));
    let packed = low_allocate(&allocations, 36);
    assert_ne!(packed, 0);
    unsafe { (present as *mut u32).write(0) };
    assert_eq!(call("RtlMakeSelfRelativeSD", &[destination, 0, present]), (3, 0xc000_0023));
    assert_eq!(unsafe { (present as *const u32).read() }, 36);
    assert_eq!(call("RtlAbsoluteToSelfRelativeSD", &[destination, packed, present]), (3, 0));
    assert_eq!(unsafe { ((packed + 4) as *const u32).read() }, 20);
    assert_eq!(call("RtlGetOwnerSecurityDescriptor", &[packed, component, source + 22]), (3, 0));
    assert_eq!(unsafe { (component as *const u32).read() }, packed + 20);
    assert_eq!(call("RtlAbsoluteToSelfRelativeSD", &[packed, packed, present]), (3, 0xc000_00e7));
    assert_eq!(call("RtlMakeSelfRelativeSD", &[packed, packed, present]), (3, 0));
    assert_eq!(call("RtlValidRelativeSecurityDescriptor", &[packed, 36, 1 | 8]), (3, 1));
    assert_eq!(call("RtlValidRelativeSecurityDescriptor", &[packed, 35, 1]), (3, 0));
    assert_eq!(call("RtlValidRelativeSecurityDescriptor", &[packed, 36, 2]), (3, 0));
    assert_eq!(call("RtlValidRelativeSecurityDescriptor", &[destination, 20, 0]), (3, 0));
    let acl = low_allocate(&allocations, 32);
    assert_ne!(acl, 0);
    assert_eq!(call("RtlCreateAcl", &[acl, 7, 2]), (3, 0xc000_0023));
    assert_eq!(call("RtlCreateAcl", &[acl, 32, 2]), (3, 0));
    assert_eq!(call("RtlValidAcl", &[acl]), (1, 1));
    assert_eq!(call("RtlGetAce", &[acl, 0, component]), (3, 0xc000_000d));
    unsafe {
        ((acl + 4) as *mut u16).write(1);
        ((acl + 8) as *mut [u8; 4]).write([0, 0, 20, 0]);
    }
    assert_eq!(call("RtlGetAce", &[acl, 0, component]), (3, 0));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 8);
    assert_eq!(call("RtlFirstFreeAce", &[acl, component]), (2, 1));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 28);
    assert_eq!(call("RtlDeleteAce", &[acl, 1]), (2, 0xc000_000d));
    unsafe {
        ((acl + 8) as *mut [u8; 8]).write([0, 0, 4, 0, 1, 0, 4, 0]);
        ((acl + 4) as *mut u16).write(2);
    }
    assert_eq!(call("RtlDeleteAce", &[acl, 0]), (2, 0));
    assert_eq!(unsafe { ((acl + 8) as *const u8).read() }, 1);
    assert_eq!(call("RtlFirstFreeAce", &[acl, component]), (2, 1));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 12);
    assert_eq!(call("RtlAddAce", &[acl, 2, 0, acl + 8, 4]), (5, 0));
    assert_eq!(call("RtlFirstFreeAce", &[acl, component]), (2, 1));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 16);
    unsafe { ((acl + 16) as *mut [u8; 4]).write([0, 0, 4, 0]) };
    assert_eq!(call("RtlAddAce", &[acl, 2, 0, acl + 16, 4]), (5, 0));
    assert_eq!(unsafe { ((acl + 8) as *const u8).read() }, 0);
    assert_eq!(unsafe { ((acl + 12) as *const u8).read() }, 1);
    assert_eq!(call("RtlAddAce", &[acl, 2, u32::MAX, acl + 8, 16]), (5, 0xc000_0099));
    let info = low_allocate(&allocations, 12);
    assert_ne!(info, 0);
    assert_eq!(call("RtlQueryInformationAcl", &[acl, info, 3, 1]), (4, 0xc000_000d));
    assert_eq!(call("RtlQueryInformationAcl", &[acl, info, 4, 1]), (4, 0));
    assert_eq!(unsafe { (info as *const u32).read() }, 2);
    assert_eq!(call("RtlQueryInformationAcl", &[acl, info, 12, 2]), (4, 0));
    assert_eq!(unsafe { (info as *const [u32; 3]).read() }, [3, 20, 12]);
    unsafe { (info as *mut u32).write(4) };
    assert_eq!(call("RtlSetInformationAcl", &[acl, info, 4, 2]), (4, 0xc000_0003));
    assert_eq!(call("RtlSetInformationAcl", &[acl, info, 3, 1]), (4, 0xc000_0023));
    assert_eq!(call("RtlSetInformationAcl", &[acl, info, 4, 1]), (4, 0));
    unsafe { (info as *mut u32).write(2) };
    assert_eq!(call("RtlSetInformationAcl", &[acl, info, 4, 1]), (4, 0xc000_000d));
    assert_eq!(call("RtlQueryInformationAcl", &[acl, info, 4, 1]), (4, 0));
    assert_eq!(unsafe { (info as *const u32).read() }, 4);
    let access_acl = low_allocate(&allocations, 56);
    assert_ne!(access_acl, 0);
    assert_eq!(call("RtlCreateAcl", &[access_acl, 56, 2]), (3, 0));
    assert_eq!(call("RtlAddAccessAllowedAce", &[access_acl, 2, 0x1234, packed + 20]), (4, 0));
    assert_eq!(call("RtlAddAccessDeniedAceEx", &[access_acl, 2, 3, 0x80, packed + 20]), (5, 0));
    assert_eq!(call("RtlGetAce", &[access_acl, 1, info]), (3, 0));
    let ace = unsafe { (info as *const u32).read() };
    assert_eq!(unsafe { (ace as *const [u8; 4]).read() }, [1, 3, 24, 0]);
    assert_eq!(unsafe { ((ace + 4) as *const u32).read() }, 0x80);
    assert_eq!(call("RtlEqualSid", &[ace + 8, packed + 20]), (2, 1));
    assert_eq!(call("RtlAddAccessAllowedAceEx", &[access_acl, 2, 0, 0, packed + 20]), (5, 0xc000_0099));
    assert_eq!(call("RtlDeleteAce", &[access_acl, 1]), (2, 0));
    assert_eq!(call("RtlAddAuditAccessAceEx", &[access_acl, 2, 3, 0x80, packed + 20, 1, 1]), (7, 0));
    assert_eq!(call("RtlGetAce", &[access_acl, 1, info]), (3, 0));
    let audit_ace = unsafe { (info as *const u32).read() };
    assert_eq!(unsafe { (audit_ace as *const [u8; 4]).read() }, [2, 0xc3, 24, 0]);
    assert_eq!(call("RtlEqualSid", &[audit_ace + 8, packed + 20]), (2, 1));
    let object_acl = low_allocate(&allocations, 128);
    assert_ne!(object_acl, 0);
    let guid = object_acl + 112;
    unsafe { (guid as *mut [u8; 16]).write([0xa5; 16]) };
    assert_eq!(call("RtlCreateAcl", &[object_acl, 112, 2]), (3, 0));
    assert_eq!(call("RtlAddAccessAllowedObjectAce", &[object_acl, 2, 0, 1, guid, 0, packed + 20]), (7, 0xc000_0059));
    assert_eq!(call("RtlAddAccessAllowedObjectAce", &[object_acl, 4, 0, 1, guid, guid, packed + 20]), (7, 0));
    assert_eq!(call("RtlAddAccessDeniedObjectAce", &[object_acl, 4, 0, 2, 0, guid, packed + 20]), (7, 0));
    assert_eq!(unsafe { (object_acl as *const u8).read() }, 4);
    assert_eq!(unsafe { ((object_acl + 16) as *const u32).read() }, 3);
    assert_eq!(unsafe { ((object_acl + 20) as *const [u8; 32]).read() }, [0xa5; 32]);
    assert_eq!(call("RtlEqualSid", &[object_acl + 52, packed + 20]), (2, 1));
    assert_eq!(unsafe { ((object_acl + 76) as *const u32).read() }, 2);
    assert_eq!(call("RtlCreateAcl", &[object_acl, 112, 2]), (3, 0));
    assert_eq!(call("RtlAddAuditAccessObjectAce", &[object_acl, 4, 2, 0x40, 0, guid, packed + 20, 1, 0]), (9, 0));
    assert_eq!(call("RtlGetAce", &[object_acl, 0, info]), (3, 0));
    let audit = unsafe { (info as *const u32).read() };
    assert_eq!(unsafe { (audit as *const [u8; 4]).read() }, [7, 0x42, 44, 0]);
    assert_eq!(unsafe { ((audit + 8) as *const u32).read() }, 2);
    assert_eq!(unsafe { ((audit + 12) as *const [u8; 16]).read() }, [0xa5; 16]);
    assert_eq!(call("RtlEqualSid", &[audit + 28, packed + 20]), (2, 1));
    let unpack = low_allocate(&allocations, 56);
    assert_ne!(unpack, 0);
    let unpack_args = [
        packed, unpack, unpack + 36, 0, unpack + 40, 0, unpack + 44,
        unpack + 20, unpack + 48, 0, unpack + 52,
    ];
    assert_eq!(call("RtlSelfRelativeToAbsoluteSD", &unpack_args), (11, 0xc000_0023));
    assert_eq!(unsafe { ((unpack + 36) as *const [u32; 5]).read() }, [20, 0, 0, 16, 0]);
    assert_eq!(call("RtlSelfRelativeToAbsoluteSD", &unpack_args), (11, 0));
    assert_eq!(unsafe { ((unpack + 4) as *const u32).read() }, unpack + 20);
    assert_eq!(call("RtlEqualSid", &[unpack + 20, packed + 20]), (2, 1));
    let copied = low_allocate(&allocations, 36);
    assert_ne!(copied, 0);
    assert_eq!(call("RtlCopySecurityDescriptor", &[packed, copied]), (2, 0));
    assert_eq!(call("RtlEqualSid", &[copied + 20, packed + 20]), (2, 1));
    assert_eq!(call("RtlCopySecurityDescriptor", &[unpack, copied]), (2, 0));
    let owner_copy = unsafe { ((copied + 4) as *const u32).read() };
    assert_ne!(owner_copy, unpack + 20);
    assert_eq!(call("RtlEqualSid", &[owner_copy, unpack + 20]), (2, 1));
    assert_eq!(call("RtlFreeSid", &[owner_copy]), (1, 0));
    let call_ole = |name: &str, args: &[u32]| {
        let import = Import { dll: "ole32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (_, com_id) = call_ole("CoGetCurrentProcess", &[]);
    assert_ne!(com_id, 0);
    assert_eq!(call_ole("CoGetCurrentProcess", &[]), (0, com_id));
    assert_eq!(call_ole("CoInitializeEx", &[0, 0]), (2, 0));
    assert_eq!(call_ole("CoGetApartmentType", &[info, info + 4]), (2, 0));
    assert_eq!(unsafe { (info as *const [u32; 2]).read() }, [1, 0]);
    unsafe { ((info + 4) as *mut u32).write(0xfeed_beef) };
    assert_eq!(call_ole("CoGetContextToken", &[info]), (1, 0));
    let mta_token = unsafe { (info as *const u32).read() };
    assert_ne!(mta_token, 0);
    assert_eq!(unsafe { ((info + 4) as *const u32).read() }, 0xfeed_beef);
    assert_eq!(call_ole("RoGetApartmentIdentifier", &[info]), (1, 0));
    assert_eq!(unsafe { (info as *const u64).read_unaligned() }, u64::from(mta_token));
    let implicit_token = std::thread::spawn(|| {
        let mut token = 0;
        assert_eq!(unsafe { mead_winapi::ole::CoGetContextToken(&mut token) }, 0);
        token
    }).join().unwrap();
    assert_eq!(implicit_token, mta_token as usize);
    let (other_id, status, kind, qualifier) = std::thread::spawn(|| {
        let mut kind = -1;
        let mut qualifier = -1;
        let status = unsafe { mead_winapi::ole::CoGetApartmentType(&mut kind, &mut qualifier) };
        (mead_winapi::ole::CoGetCurrentProcess(), status, kind, qualifier)
    }).join().unwrap();
    assert_ne!(other_id, com_id);
    assert_eq!((status, kind, qualifier), (0, 1, 1));
    assert_eq!(call_ole("CoUninitialize", &[]), (0, 0));
    unsafe { ((info + 4) as *mut u32).write(0xfeed_beef) };
    assert_eq!(call_ole("CoIncrementMTAUsage", &[info]), (1, 0));
    let cookie = unsafe { (info as *const u32).read() };
    assert_ne!(cookie, 0);
    assert_eq!(unsafe { ((info + 4) as *const u32).read() }, 0xfeed_beef);
    assert_eq!(call_ole("CoGetApartmentType", &[info, info + 4]), (2, 0));
    assert_eq!(unsafe { (info as *const [u32; 2]).read() }, [1, 1]);
    assert_eq!(call_ole("CoDecrementMTAUsage", &[cookie]), (1, 0));
    assert_eq!(call_ole("CoDecrementMTAUsage", &[cookie]), (1, 0x8007_0057));
    assert_eq!(call_ole("CoGetContextToken", &[info]), (1, 0x8004_01f0));
    assert_eq!(call_ole("CoGetContextToken", &[0]), (1, 0x8000_4003));
    let mut previous_token = mta_token;
    for _ in 0..2 {
        assert_eq!(call_ole("CoInitializeEx", &[0, 2]), (2, 0));
        assert_eq!(call_ole("CoGetContextToken", &[info]), (1, 0));
        let sta_token = unsafe { (info as *const u32).read() };
        assert_ne!(sta_token, previous_token);
        assert_eq!(call_ole("CoGetContextToken", &[info]), (1, 0));
        assert_eq!(unsafe { (info as *const u32).read() }, sta_token);
        assert_eq!(call_ole("CoUninitialize", &[]), (0, 0));
        previous_token = sta_token;
    }
    let call_advapi = |name: &str, args: &[u32]| {
        let import = Import { dll: "advapi32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    unsafe { (present as *mut u32).write(0) };
    unsafe { (info as *mut u32).write(0) };
    assert_eq!(call_advapi("CreateWellKnownSid", &[26, 0, 0, info]), (4, 0));
    assert_eq!(mead_rt::guest_last_error(), 122);
    assert_eq!(unsafe { (info as *const u32).read() }, 16);
    assert_eq!(call_advapi("CreateWellKnownSid", &[26, 0, unpack + 20, info]), (4, 1));
    assert_eq!(call_advapi("IsWellKnownSid", &[unpack + 20, 26]), (2, 1));
    assert_eq!(call_advapi("IsWellKnownSid", &[unpack + 20, 27]), (2, 0));
    let accounts = low_allocate(&allocations, 80);
    assert_ne!(accounts, 0);
    let account = [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0];
    unsafe {
        (accounts as *mut [u8; 28]).write(account);
        ((accounts + 28) as *mut [u8; 28]).write(account);
        ((accounts + 52) as *mut u8).write(5);
        (info as *mut u32).write(23);
    }
    assert_eq!(call_advapi("GetWindowsAccountDomainSid", &[accounts, accounts + 56, info]), (3, 0));
    assert_eq!(mead_rt::guest_last_error(), 122);
    assert_eq!(unsafe { (info as *const u32).read() }, 24);
    assert_eq!(call_advapi("GetWindowsAccountDomainSid", &[accounts, accounts + 56, info]), (3, 1));
    assert_eq!(unsafe { ((accounts + 57) as *const u8).read() }, 4);
    assert_eq!(call_advapi("EqualDomainSid", &[accounts, accounts + 28, info]), (3, 1));
    assert_eq!(unsafe { (info as *const u32).read() }, 1);
    unsafe { ((accounts + 48) as *mut u8).write(9) };
    assert_eq!(call_advapi("EqualDomainSid", &[accounts, accounts + 28, info]), (3, 1));
    assert_eq!(unsafe { (info as *const u32).read() }, 0);
    let label = accounts + 56;
    unsafe { (info as *mut u32).write(24) };
    assert_eq!(call_advapi("CreateWellKnownSid", &[67, 0, label, info]), (4, 1));
    assert_eq!(call("RtlCreateAcl", &[object_acl, 112, 2]), (3, 0));
    assert_eq!(call_advapi("AddMandatoryAce", &[object_acl, 2, 0, 1, label]), (5, 1));
    assert_eq!(call("RtlGetAce", &[object_acl, 0, info]), (3, 0));
    let mandatory = unsafe { (info as *const u32).read() };
    assert_eq!(unsafe { (mandatory as *const [u8; 4]).read() }, [0x11, 0, 20, 0]);
    assert_eq!(call("RtlEqualSid", &[mandatory + 8, label]), (2, 1));
    let sid_args = [packed + 22, 2, 32, 544, 0, 0, 0, 0, 0, 0, info];
    assert_eq!(call("RtlAllocateAndInitializeSid", &sid_args), (11, 0));
    let allocated_sid = unsafe { (info as *const u32).read() };
    assert_eq!(call_advapi("IsWellKnownSid", &[allocated_sid, 26]), (2, 1));
    assert_eq!(call("RtlFreeSid", &[allocated_sid]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&allocated_sid));
    assert_eq!(call_advapi("GetSidLengthRequired", &[2]), (1, 16));
    assert_eq!(call_advapi("InitializeSid", &[unpack + 20, packed + 22, 2]), (3, 1));
    assert_eq!(call_advapi("GetSidIdentifierAuthority", &[unpack + 20]), (1, unpack + 22));
    assert_eq!(call_advapi("GetSidSubAuthority", &[unpack + 20, 1]), (2, unpack + 32));
    assert_eq!(call_advapi("GetSidSubAuthorityCount", &[unpack + 20]), (1, unpack + 21));
    assert_eq!(call_advapi("EqualPrefixSid", &[unpack + 20, packed + 20]), (2, 1));
    unsafe { (info as *mut [u32; 2]).write([0, 0]) };
    assert_eq!(call("RtlConvertSidToUnicodeString", &[info, unpack + 20, 0]), (3, 0x8000_0005));
    assert_eq!(unsafe { (info as *const u16).read() }, 18);
    assert_eq!(call("RtlConvertSidToUnicodeString", &[info, unpack + 20, 1]), (3, 0));
    let [lengths, text_buffer] = unsafe { (info as *const [u32; 2]).read() };
    assert_eq!(lengths, 0x0014_0012);
    assert_eq!(unsafe { mead_rt::wide_to_string(text_buffer as *const u16) }.as_deref(), Some("S-1-5-0-0"));
    assert_eq!(call("RtlFreeUnicodeString", &[info]), (1, 0));
    assert!(!allocations.lock().unwrap().contains_key(&text_buffer));
    assert_eq!(call_advapi("ConvertSidToStringSidA", &[unpack + 20, info]), (2, 1));
    let sid_text = unsafe { (info as *const u32).read() };
    assert_eq!(unsafe { CStr::from_ptr(sid_text as *const i8) }, c"S-1-5-0-0");
    assert_eq!(call_advapi("ConvertStringSidToSidA", &[sid_text, info]), (2, 1));
    let parsed_sid = unsafe { (info as *const u32).read() };
    assert_eq!(call("RtlEqualSid", &[unpack + 20, parsed_sid]), (2, 1));
    allocations.lock().unwrap().remove(&sid_text);
    allocations.lock().unwrap().remove(&parsed_sid);
    assert_eq!(call_advapi("IsValidSid", &[packed + 20]), (1, 1));
    assert_eq!(call_advapi("GetLengthSid", &[packed + 20]), (1, 16));
    assert_eq!(call_advapi("CopySid", &[15, unpack + 20, packed + 20]), (3, 0));
    assert_eq!(mead_rt::guest_last_error(), 122);
    assert_eq!(call_advapi("CopySid", &[16, unpack + 20, packed + 20]), (3, 1));
    assert_eq!(call_advapi("IsValidAcl", &[acl]), (1, 1));
    unsafe { ((info + 4) as *mut u32).write_unaligned(0xfeed_beef) };
    assert_eq!(call_advapi("GetAce", &[acl, 0, info]), (3, 1));
    assert_eq!(unsafe { (info as *const u32).read() }, acl + 8);
    assert_eq!(unsafe { ((info + 4) as *const u32).read() }, 0xfeed_beef);
    unsafe { (mapping as *mut u32).write(0x7000_0100) };
    assert_eq!(call_advapi("MapGenericMask", &[mapping, mapping + 4]), (2, 0));
    assert_eq!(unsafe { (mapping as *const u32).read() }, 0x10e);
    assert_eq!(call_advapi("FindFirstFreeAce", &[acl, component]), (2, 1));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 20);
    assert_eq!(call_advapi("DeleteAce", &[acl, 3]), (2, 0));
    assert_eq!(mead_rt::guest_last_error(), 87);
    assert_eq!(call_advapi("DeleteAce", &[acl, 0]), (2, 1));
    assert_eq!(call_advapi("FindFirstFreeAce", &[acl, component]), (2, 1));
    assert_eq!(unsafe { (component as *const u32).read() }, acl + 16);
    assert_eq!(call_advapi("FindFirstFreeAce", &[0, component]), (2, 0));
    assert_eq!(unsafe { (component as *const u32).read() }, 0);
    assert_eq!(mead_rt::guest_last_error(), 1336);
    assert_eq!(call_advapi("MakeSelfRelativeSD", &[unpack, 0, present]), (3, 0));
    assert_eq!(mead_rt::guest_last_error(), 122);
    assert_eq!(call_advapi("MakeSelfRelativeSD", &[unpack, packed, present]), (3, 1));
    assert_eq!(call_advapi("MakeAbsoluteSD", &unpack_args), (11, 1));
    let rm = unpack + 35;
    unsafe { (rm as *mut u8).write(0xa7) };
    assert_eq!(call_advapi("GetSecurityDescriptorRMControl", &[packed, rm]), (2, 13));
    assert_eq!(unsafe { (rm as *const u8).read() }, 0xa7);
    assert_eq!(call_advapi("SetSecurityDescriptorRMControl", &[packed, rm]), (2, 0));
    assert_eq!(call_advapi("GetSecurityDescriptorRMControl", &[packed, rm]), (2, 0));
    assert_eq!(unsafe { (rm as *const u8).read() }, 0xa7);
    assert_eq!(unsafe { ((packed + 2) as *const u16).read() } & 0xc000, 0xc000);
    assert_eq!(call_advapi("SetSecurityDescriptorRMControl", &[packed, 0]), (2, 0));
    assert_eq!(call_advapi("GetSecurityDescriptorRMControl", &[packed, rm]), (2, 13));
    assert_eq!(call_advapi("IsValidSecurityDescriptor", &[packed]), (1, 1));
    assert_eq!(call_advapi("GetSecurityDescriptorOwner", &[packed, info, info + 4]), (3, 1));
    assert_eq!(unsafe { (info as *const [u32; 2]).read() }, [packed + 20, 1]);
    assert_eq!(call_advapi("GetSecurityDescriptorSacl", &[packed, info, info + 4, info + 8]), (4, 1));
    assert_eq!(unsafe { (info as *const [u32; 3]).read() }, [1, 0, 0]);
    assert_eq!(call_advapi("GetSecurityDescriptorControl", &[packed, info, info + 4]), (3, 1));
    assert_eq!(unsafe { ((info + 4) as *const u32).read() }, 1);
    assert_eq!(call_advapi("GetSecurityDescriptorLength", &[unpack]), (1, 36));
    assert_eq!(call_advapi("SetSecurityDescriptorGroup", &[unpack, packed + 20, 0x100]), (3, 1));
    assert_eq!(call_advapi("GetSecurityDescriptorGroup", &[unpack, info, info + 4]), (3, 1));
    assert_eq!(unsafe { (info as *const [u32; 2]).read() }, [packed + 20, 1]);
    assert_eq!(call_advapi("SetSecurityDescriptorSacl", &[unpack, 0, 0, 0]), (4, 1));
    assert_eq!(call_advapi("GetSecurityDescriptorSacl", &[unpack, info, info + 4, info + 8]), (4, 1));
    assert_eq!(unsafe { (info as *const [u32; 3]).read() }, [0, 0, 0]);
    assert_eq!(call_advapi("SetSecurityDescriptorOwner", &[packed, 0, 0]), (3, 0));
    assert_eq!(mead_rt::guest_last_error(), 1338);
    assert_eq!(call("RtlSetControlSecurityDescriptor", &[packed, 0x1000, 0x1000]), (3, 0));
    assert_eq!(unsafe { ((packed + 2) as *const u16).read() } & 0x9000, 0x9000);
    assert_eq!(call_advapi("SetSecurityDescriptorControl", &[packed, 0x1000, 0]), (3, 1));
    assert_eq!(unsafe { ((packed + 2) as *const u16).read() } & 0x9000, 0x8000);
    assert_eq!(call_advapi("SetSecurityDescriptorControl", &[packed, 0x8000, 0]), (3, 0));
    assert_eq!(mead_rt::guest_last_error(), 87);
    unsafe { ((destination + 2) as *mut u16).write(0x8000) };
    assert_eq!(call("RtlSetOwnerSecurityDescriptor", &[destination, 0, 0]), (3, 0xc000_0079));
    assert_eq!(unsafe { ((destination + 4) as *const u32).read() }, source);
    assert_eq!(call("RtlMoveMemory", &[left + 1, left, 4]), (3, 0));
    assert_eq!(unsafe { (left as *const [u8; 5]).read() }, [4, 4, 3, 2, 1]);
    assert_eq!(call("RtlFillMemory", &[left + 2, 2, 0x1ab]), (3, 0));
    assert_eq!(call("RtlZeroMemory", &[left + 4, 1]), (2, 0));
    assert_eq!(unsafe { (left as *const [u8; 5]).read() }, [4, 4, 0xab, 0xab, 0]);
}

#[cfg(test)]
#[test]
fn x86_nt_epoch_conversions_check_unsigned_range() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 16);
    assert_ne!(buffer, 0);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let seconds = buffer + 8;
    assert_eq!(call("RtlSecondsSince1970ToTime", &[0, buffer]), (2, 0));
    assert_eq!(unsafe { (buffer as *const i64).read() }, 116_444_736_000_000_000);
    unsafe { (seconds as *mut u32).write(99) };
    assert_eq!(call("RtlTimeToSecondsSince1980", &[buffer, seconds]), (2, 0));
    assert_eq!(unsafe { (seconds as *const u32).read() }, 99);
    assert_eq!(call("RtlSecondsSince1980ToTime", &[u32::MAX, buffer]), (2, 0));
    assert_eq!(call("RtlTimeToSecondsSince1980", &[buffer, seconds]), (2, 1));
    assert_eq!(unsafe { (seconds as *const u32).read() }, u32::MAX);
    assert_eq!(call("RtlTimeToSecondsSince1970", &[buffer, seconds]), (2, 0));
    let fields = low_allocate(&allocations, 16);
    assert_ne!(fields, 0);
    unsafe { (fields as *mut [i16; 8]).write([2024, 2, 29, 23, 12, 34, 567, 0]) };
    assert_eq!(call("RtlTimeFieldsToTime", &[fields, buffer]), (2, 1));
    assert_eq!(call("RtlTimeToTimeFields", &[buffer, fields]), (2, 0));
    assert_eq!(unsafe { (fields as *const [i16; 8]).read() }, [2024, 2, 29, 23, 12, 34, 567, 4]);
    unsafe { (buffer as *mut i64).write(900_610_020_000) };
    assert_eq!(call("RtlTimeToElapsedTimeFields", &[buffer, fields]), (2, 0));
    assert_eq!(unsafe { (fields as *const [i16; 8]).read() }, [0, 0, 1, 1, 1, 1, 2, 4]);
}

#[cfg(test)]
#[test]
fn x86_timezone_conversions_handle_fixed_bias_and_dst() {
    let allocations = Mutex::new(Allocations::default());
    let workspace = low_allocate(&allocations, 464);
    assert_ne!(workspace, 0);
    let query = Import { dll: "kernel32.dll".into(), name: "GetTimeZoneInformation".into() };
    assert_eq!(
        unsafe { dispatch(&query, &[workspace], 0, [0; 2], &allocations) },
        Some((1, 0)),
    );
    assert_eq!(unsafe { ((workspace + 70) as *const u16).read_unaligned() }, 0);
    assert_eq!(
        unsafe { dispatch(&query, &[0], 0, [0; 2], &allocations) },
        Some((1, u32::MAX)),
    );
    assert_eq!(mead_rt::guest_last_error(), 87);
    let dynamic = Import { dll: "kernel32.dll".into(), name: "GetDynamicTimeZoneInformation".into() };
    let year = Import { dll: "kernel32.dll".into(), name: "GetTimeZoneInformationForYear".into() };
    assert_eq!(unsafe { dispatch(&dynamic, &[workspace], 0, [0; 2], &allocations) }, Some((1, 0)));
    assert_eq!(unsafe { ((workspace + 428) as *const u8).read() }, 1);
    assert_eq!(
        unsafe { dispatch(&year, &[2024, workspace, workspace], 0, [0; 2], &allocations) },
        Some((3, 1)),
    );
    unsafe { ((workspace + 428) as *mut u8).write(0) };
    let bounds = Import {
        dll: "kernel32.dll".into(),
        name: "GetDynamicTimeZoneInformationEffectiveYears".into(),
    };
    assert_eq!(
        unsafe { dispatch(&bounds, &[workspace, workspace + 432, workspace + 436], 0, [0; 2], &allocations) },
        Some((3, 2)),
    );
    let utc = workspace + 432;
    let local = utc + 16;
    unsafe {
        (workspace as *mut i32).write(300);
        (utc as *mut [u16; 8]).write([2024, 3, 5, 1, 2, 30, 0, 123]);
    }
    let call = |name: &str, input, output| {
        let import = Import { dll: "kernel32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, &[workspace, input, output], 0, [0; 2], &allocations) }.unwrap()
    };
    assert_eq!(call("SystemTimeToTzSpecificLocalTime", utc, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 2, 4, 29, 21, 30, 0, 123]);
    assert_eq!(call("TzSpecificLocalTimeToSystemTime", local, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 5, 1, 2, 30, 0, 123]);
    unsafe {
        ((workspace + 68) as *mut [u16; 8]).write([0, 11, 0, 1, 2, 0, 0, 0]);
        ((workspace + 152) as *mut [u16; 8]).write([0, 3, 0, 2, 2, 0, 0, 0]);
        ((workspace + 168) as *mut i32).write(-60);
        (utc as *mut [u16; 8]).write([2024, 3, 0, 10, 6, 59, 59, 999]);
    }
    assert_eq!(call("SystemTimeToTzSpecificLocalTime", utc, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 1, 59, 59, 999]);
    unsafe { (utc as *mut [u16; 8]).write([2024, 3, 0, 10, 7, 0, 0, 0]) };
    assert_eq!(call("SystemTimeToTzSpecificLocalTime", utc, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 3, 0, 0, 0]);
    assert_eq!(call("TzSpecificLocalTimeToSystemTime", local, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 7, 0, 0, 0]);
    assert_eq!(call("SystemTimeToTzSpecificLocalTimeEx", utc, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 3, 0, 0, 0]);
    unsafe { ((workspace + 428) as *mut u8).write(1) };
    assert_eq!(call("SystemTimeToTzSpecificLocalTimeEx", utc, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 2, 0, 0, 0]);
    assert_eq!(call("TzSpecificLocalTimeToSystemTimeEx", local, local), (3, 1));
    assert_eq!(unsafe { (local as *const [u16; 8]).read() }, [2024, 3, 0, 10, 7, 0, 0, 0]);
}

#[cfg(test)]
#[test]
fn x86_dynamic_timezone_years_read_guest_registry() {
    const CHILD: &str = "MEAD_TEST_DYNAMIC_TIMEZONE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("mead-test-timezone-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "run_x86::x86_dynamic_timezone_years_read_guest_registry"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &dir)
            .status().unwrap();
        assert!(status.success());
        std::fs::remove_dir_all(dir).unwrap();
        return;
    }

    use mead_winapi::advapi32::{InstallerRegistryValue, installer_registry_write};
    let path = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\Mead Test\Dynamic DST";
    installer_registry_write(vec![
        (path.into(), Some(("FirstEntry".into(), InstallerRegistryValue::Dword(2006)))),
        (path.into(), Some(("LastEntry".into(), InstallerRegistryValue::Dword(2025)))),
    ]).unwrap();
    let base = path.strip_prefix("HKLM\\").unwrap().strip_suffix("\\Dynamic DST").unwrap();
    let subkey: Vec<_> = base.encode_utf16().chain([0]).collect();
    let mut handle = 0;
    let mut rule = [0u8; 44];
    rule[..4].copy_from_slice(&300i32.to_le_bytes());
    unsafe {
        use mead_winapi::advapi32::{RegCloseKey, RegCreateKeyExW, RegSetValueExW};
        assert_eq!(RegCreateKeyExW(
            0x8000_0002, subkey.as_ptr(), 0, ptr::null(), 0, 0, ptr::null(),
            &mut handle, ptr::null_mut(),
        ), 0);
        let tzi = [84u16, 90, 73, 0];
        assert_eq!(RegSetValueExW(handle, tzi.as_ptr(), 0, 3, rule.as_ptr(), 44), 0);
        assert_eq!(RegCloseKey(handle), 0);
    }
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 440);
    assert_ne!(buffer, 0);
    let ansi_path = std::ffi::CString::new(base).unwrap();
    let name = low_allocate(&allocations, ansi_path.as_bytes_with_nul().len());
    assert_ne!(name, 0);
    let registry = |name: &str| Import { dll: "advapi32.dll".into(), name: name.into() };
    unsafe {
        ptr::copy_nonoverlapping(ansi_path.as_ptr().cast::<u8>(), name as *mut u8, ansi_path.as_bytes_with_nul().len());
        let output = (buffer + 432) as *mut u32;
        output.add(1).write_unaligned(0xdead_beef);
        for api in ["RegOpenKeyA", "RegCreateKeyA"] {
            assert_eq!(
                dispatch(&registry(api), &[0x8000_0002, name, buffer + 432], 0, [0; 2], &allocations),
                Some((3, 0)),
            );
            assert_eq!(output.add(1).read_unaligned(), 0xdead_beef);
            let key = output.read_unaligned();
            let enumerate_key = registry("RegEnumKeyW");
            let expected: Vec<_> = "dynamic dst".encode_utf16().chain([0]).collect();
            let capacity = expected.len() as u32;
            (buffer as *mut u16).write(0xabcd);
            assert_eq!(
                dispatch(&enumerate_key, &[key, 0, buffer, capacity - 1], 0, [0; 2], &allocations),
                Some((4, 234)),
            );
            assert_eq!((buffer as *const u16).read(), 0xabcd);
            assert_eq!(
                dispatch(&enumerate_key, &[key, 0, buffer, capacity], 0, [0; 2], &allocations),
                Some((4, 0)),
            );
            assert_eq!(std::slice::from_raw_parts(buffer as *const u16, expected.len()), expected);
            assert_eq!(
                dispatch(&enumerate_key, &[key, 1, buffer, capacity], 0, [0; 2], &allocations),
                Some((4, 259)),
            );
            assert_eq!(mead_winapi::advapi32::RegCloseKey(key as usize), 0);
        }
    }
    let enumerate = Import { dll: "kernel32.dll".into(), name: "EnumDynamicTimeZoneInformation".into() };
    assert_eq!(unsafe { dispatch(&enumerate, &[0, buffer], 0, [0; 2], &allocations) }, Some((2, 0)));
    assert_eq!(unsafe { (buffer as *const i32).read() }, 300);
    assert_eq!(unsafe { dispatch(&enumerate, &[1, buffer], 0, [0; 2], &allocations) }, Some((2, 259)));
    let import = Import {
        dll: "kernel32.dll".into(),
        name: "GetDynamicTimeZoneInformationEffectiveYears".into(),
    };
    assert_eq!(
        unsafe { dispatch(&import, &[buffer, buffer + 432, buffer + 436], 0, [0; 2], &allocations) },
        Some((3, 0)),
    );
    assert_eq!(unsafe { ((buffer + 432) as *const [u32; 2]).read() }, [2006, 2025]);
}

#[cfg(test)]
#[test]
fn x86_registry_notification_signals_when_the_watched_key_closes() {
    const CHILD: &str = "MEAD_TEST_REGISTRY_NOTIFY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = std::env::temp_dir().join(format!("mead-test-registry-notify-{}", std::process::id()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "run_x86::x86_registry_notification_signals_when_the_watched_key_closes"])
            .env(CHILD, "1")
            .env("MEAD_CONFIG_DIR", &dir)
            .status().unwrap();
        if dir.exists() {
            std::fs::remove_dir_all(dir).unwrap();
        }
        assert!(status.success());
        return;
    }

    use mead_winapi::{advapi32, storage, sync};

    let allocations = Mutex::new(Allocations::default());
    let mut key = 0;
    let name = "RegNotifyChangeKeyValue";
    assert!(DYNAMIC.contains(&("advapi32.dll", name)));
    let import = Import { dll: "advapi32.dll".into(), name: name.into() };
    unsafe {
        assert_eq!(advapi32::RegOpenCurrentUser(0, &mut key), 0);
        let event = sync::CreateEventW(ptr::null(), 1, 0, ptr::null());
        assert_ne!(event, 0);
        assert_eq!(
            dispatch(&import, &[key as u32, 0, 4, event as u32, 1], 0, [0; 2], &allocations),
            Some((5, 0)),
        );
        assert_eq!(sync::WaitForSingleObject(event, 0), 258);
        assert_eq!(advapi32::RegCloseKey(key), 0);
        assert_eq!(sync::WaitForSingleObject(event, 3000), 0);
        assert_eq!(storage::CloseHandle(event), 1);
    }
}

#[cfg(test)]
#[test]
fn x86_interrupt_time_adapters_write_monotonic_100ns_values() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 8);
    assert_ne!(buffer, 0);
    let call = |name: &str, output| {
        let import = Import { dll: "kernel32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, &[output], 0, [0; 2], &allocations) }.unwrap()
    };
    let read = || unsafe { (buffer as *const u64).read_unaligned() };
    assert_eq!(call("QueryUnbiasedInterruptTime", buffer), (1, 1));
    let unbiased = read();
    assert_eq!(call("QueryUnbiasedInterruptTimePrecise", buffer), (1, 0));
    assert!(read() >= unbiased);
    assert_eq!(call("QueryInterruptTime", buffer), (1, 0));
    let biased = read();
    assert!(biased >= unbiased);
    assert_eq!(call("QueryInterruptTimePrecise", buffer), (1, 0));
    assert!(read() >= biased);
    assert_eq!(call("QueryUnbiasedInterruptTime", 0), (1, 0));
    assert_eq!(mead_rt::guest_last_error(), 87);
}

#[cfg(test)]
#[test]
fn x86_nt_object_waits_report_index_timeout_and_invalid_handle() {
    use mead_winapi::sync;
    let allocations = Mutex::new(Allocations::default());
    let scratch = low_allocate(&allocations, 24);
    assert_ne!(scratch, 0);
    let first = unsafe { sync::CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    let second = unsafe { sync::CreateEventW(ptr::null(), 1, 1, ptr::null()) };
    let deadline = scratch + 16;
    unsafe { (scratch as *mut [u32; 2]).write([first as u32, second as u32]) };
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    mead_rt::set_guest_last_error(42);
    assert_eq!(call("NtWaitForMultipleObjects", &[2, scratch, 1, 0, deadline]), (5, 1));
    assert_eq!(call("NtWaitForMultipleObjects", &[2, scratch, 0, 0, deadline]), (5, 0x102));
    assert_eq!(call("NtWaitForSingleObject", &[0, 0, deadline]), (3, 0xc000_0008));
    assert!(matches!(call("NtDelayExecution", &[0, deadline]), (2, 0 | 0x4000_0024)));
    assert!(matches!(call("ZwYieldExecution", &[]), (0, 0 | 0x4000_0024)));
    assert_eq!(call("ZwSetEvent", &[first as u32, scratch]), (2, 0));
    assert_eq!(unsafe { (scratch as *const i32).read() }, 0);
    assert_eq!(call("NtResetEvent", &[first as u32, scratch]), (2, 0));
    assert_eq!(unsafe { (scratch as *const i32).read() }, 1);
    let query = |name, length| call(name, &[second as u32, 0, scratch, length, scratch + 12]);
    assert_eq!(query("NtQueryEvent", 4), (5, 0xc000_0004));
    assert_eq!(query("ZwQueryEvent", 8), (5, 0));
    assert_eq!(unsafe { (scratch as *const [i32; 2]).read() }, [0, 1]);
    assert_eq!(unsafe { ((scratch + 12) as *const u32).read() }, 8);
    assert_eq!(call("NtClearEvent", &[second as u32]), (1, 0));
    assert_eq!(call("NtWaitForSingleObject", &[second as u32, 0, deadline]), (3, 0x102));
    assert_eq!(query("NtQueryEvent", 8), (5, 0));
    assert_eq!(unsafe { (scratch as *const [i32; 2]).read() }, [0, 0]);
    assert_eq!(call("NtSetEvent", &[0, scratch + 12]), (2, 0xc000_0008));
    assert_eq!(unsafe { ((scratch + 12) as *const u32).read() }, 8);
    assert_eq!(call("ZwSetEventBoostPriority", &[first as u32]), (1, 0));
    assert_eq!(call("NtWaitForSingleObject", &[first as u32, 0, deadline]), (3, 0));
    assert_eq!(call("NtSetEventBoostPriority", &[0]), (1, 0xc000_0008));
    assert_eq!(call("NtCreateEvent", &[scratch, 0x0010_0001, 0, 1, 1]), (5, 0));
    let restricted = unsafe { (scratch as *const u32).read() };
    assert_ne!(restricted, 0);
    assert_eq!(call("NtSetEvent", &[restricted, 0]), (2, 0xc000_0022));
    assert_eq!(call("NtQueryEvent", &[restricted, 0, scratch, 8, 0]), (5, 0));
    assert_eq!(unsafe { (scratch as *const [i32; 2]).read() }, [1, 1]);
    assert_eq!(call("NtWaitForSingleObject", &[restricted, 0, deadline]), (3, 0));
    assert_eq!(call("NtWaitForSingleObject", &[restricted, 0, deadline]), (3, 0x102));
    mead_winapi::storage::CloseHandle(restricted as usize);
    assert_eq!(mead_rt::guest_last_error(), 42);
    mead_winapi::storage::CloseHandle(first);
    mead_winapi::storage::CloseHandle(second);
}

#[cfg(test)]
#[test]
fn x86_win32_event_ansi_exports_share_named_state() {
    let allocations = Mutex::new(Allocations::default());
    let name = b"pe32-test-event\0";
    let address = low_allocate(&allocations, name.len());
    assert_ne!(address, 0);
    unsafe { ptr::copy_nonoverlapping(name.as_ptr(), address as *mut u8, name.len()) };
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "kernel32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (4, creator) = call("CreateEventExA", &[0, address, 0, 2]) else {
        panic!("wrong PE32 CreateEventExA argument count");
    };
    let (3, opened) = call("OpenEventA", &[0x0010_0000, 0, address]) else {
        panic!("wrong PE32 OpenEventA argument count");
    };
    assert_ne!(creator, 0);
    assert_ne!(opened, 0);
    assert_eq!(call("SetEvent", &[creator]), (1, 1));
    assert_eq!(call("WaitForSingleObject", &[opened, 0]), (2, 0));
    assert_eq!(call("WaitForSingleObject", &[opened, 0]), (2, 0x102));
    mead_winapi::storage::CloseHandle(opened as usize);
    mead_winapi::storage::CloseHandle(creator as usize);
}

#[cfg(test)]
#[test]
fn x86_nt_release_mutant_reports_previous_recursive_count() {
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 4);
    assert_ne!(output, 0);
    let create = Import { dll: "ntdll.dll".into(), name: "NtCreateMutant".into() };
    assert_eq!(
        unsafe { dispatch(&create, &[output, 0x001f_0001, 0, 1], 0, [0; 2], &allocations) },
        Some((4, 0)),
    );
    let handle = unsafe { (output as *const u32).read() } as usize;
    assert_ne!(handle, 0);
    assert_eq!(mead_winapi::sync::WaitForSingleObject(handle, 0), 0);
    let import = Import { dll: "ntdll.dll".into(), name: "ZwReleaseMutant".into() };
    let release = || unsafe { dispatch(&import, &[handle as u32, output], 0, [0; 2], &allocations) }.unwrap();
    assert_eq!(release(), (2, 0));
    assert_eq!(unsafe { (output as *const i32).read() }, -1);
    assert_eq!(release(), (2, 0));
    assert_eq!(unsafe { (output as *const i32).read() }, 0);
    assert_eq!(release(), (2, 0xc000_0046));
    assert_eq!(unsafe { (output as *const i32).read() }, 0);
    mead_winapi::storage::CloseHandle(handle);
    let create_ex = Import { dll: "kernel32.dll".into(), name: "CreateMutexExA".into() };
    let Some((4, restricted)) = (unsafe {
        dispatch(&create_ex, &[0, 0, 1, 0x0010_0000], 0, [0; 2], &allocations)
    }) else {
        panic!("wrong PE32 CreateMutexExA argument count");
    };
    assert_ne!(restricted, 0);
    assert_eq!(
        unsafe { dispatch(&import, &[restricted, output], 0, [0; 2], &allocations) },
        Some((2, 0xc000_0022)),
    );
    mead_winapi::storage::CloseHandle(restricted as usize);
}

#[cfg(test)]
#[test]
fn x86_nt_semaphore_query_and_release_preserve_counts() {
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 16);
    assert_ne!(output, 0);
    let name = low_allocate(&allocations, 32);
    assert_ne!(name, 0);
    let ansi = b"pe32-test-semaphore\0";
    unsafe { ptr::copy_nonoverlapping(ansi.as_ptr(), name as *mut u8, ansi.len()) };
    let kernel = |name: &str, args: &[u32]| {
        let import = Import { dll: "kernel32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (6, handle) = kernel("CreateSemaphoreExA", &[0, 1, 3, name, 0, 0x001f_0003]) else {
        panic!("wrong PE32 CreateSemaphoreExA argument count");
    };
    let (3, opened) = kernel("OpenSemaphoreA", &[0x0010_0001, 0, name]) else {
        panic!("wrong PE32 OpenSemaphoreA argument count");
    };
    let (handle, opened) = (handle as usize, opened as usize);
    let name: Vec<u16> = "pe32-test-semaphore".encode_utf16().chain([0]).collect();
    assert_ne!(opened, 0);
    assert_ne!(handle, 0);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "ntdll.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let attributes = low_allocate(&allocations, 40);
    let buffer = low_allocate(&allocations, name.len() * 2);
    assert_ne!(attributes, 0);
    assert_ne!(buffer, 0);
    let length = ((name.len() - 1) * 2) as u32;
    unsafe {
        ptr::copy_nonoverlapping(name.as_ptr(), buffer as *mut u16, name.len());
        (attributes as *mut [u32; 6]).write([24, 0, attributes + 24, 0, 0, 0]);
        ((attributes + 24) as *mut [u32; 2]).write([length | (length << 16), buffer]);
    }
    assert_eq!(call("NtCreateSemaphore", &[output, 1, attributes, 0, 1]), (5, 0xc000_0035));
    assert_eq!(call("ZwOpenSemaphore", &[output, 1, attributes]), (3, 0));
    let nt_handle = unsafe { (output as *const u32).read() };
    assert_ne!(nt_handle, 0);
    mead_winapi::storage::CloseHandle(nt_handle as usize);
    let query = || call("ZwQuerySemaphore", &[opened as u32, 0, output, 8, output + 8]);
    assert_eq!(query(), (5, 0));
    assert_eq!(unsafe { (output as *const [i32; 3]).read() }, [1, 3, 8]);
    assert_eq!(call("NtReleaseSemaphore", &[handle as u32, 2, output]), (3, 0));
    assert_eq!(unsafe { (output as *const i32).read() }, 1);
    assert_eq!(call("NtReleaseSemaphore", &[handle as u32, 1, output]), (3, 0xc000_0047));
    assert_eq!(unsafe { (output as *const i32).read() }, 1);
    assert_eq!(query(), (5, 0));
    assert_eq!(unsafe { (output as *const [i32; 3]).read() }, [3, 3, 8]);
    assert_eq!(call("NtReleaseSemaphore", &[opened as u32, 1, output]), (3, 0xc000_0022));
    assert_eq!(mead_winapi::sync::WaitForSingleObject(opened, 0), 0);
    assert_eq!(query(), (5, 0));
    assert_eq!(unsafe { (output as *const [i32; 3]).read() }, [2, 3, 8]);
    mead_winapi::storage::CloseHandle(handle);
    let reopened = unsafe { mead_winapi::sync::OpenSemaphoreW(1, 0, name.as_ptr()) };
    assert_ne!(reopened, 0);
    mead_winapi::storage::CloseHandle(opened);
    mead_winapi::storage::CloseHandle(reopened);
    assert_eq!(unsafe { mead_winapi::sync::OpenSemaphoreW(1, 0, name.as_ptr()) }, 0);
    assert_eq!(mead_rt::guest_last_error(), 2);
}

#[cfg(test)]
#[test]
fn x86_address_waits_distinguish_ntstatus_from_win32_errors() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 32);
    assert_ne!(buffer, 0);
    let call = |dll: &str, name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (value, expected, timeout) = (buffer, buffer + 4, buffer + 8);
    mead_rt::set_guest_last_error(42);
    assert_eq!(call("ntdll.dll", "RtlWaitOnAddress", &[value, expected, 4, timeout]), (4, 0x102));
    assert_eq!(mead_rt::guest_last_error(), 42);
    assert_eq!(call("kernel32.dll", "WaitOnAddress", &[value, expected, 4, 0]), (4, 0));
    assert_eq!(mead_rt::guest_last_error(), 1460);
    assert_eq!(call("ntdll.dll", "RtlWaitOnAddress", &[value, expected, 3, timeout]), (4, 0xc000_000d));
    assert_eq!(mead_rt::guest_last_error(), 1460);
    unsafe { (value as *mut u32).write(1) };
    assert_eq!(call("ntdll.dll", "RtlWaitOnAddress", &[value, expected, 4, timeout]), (4, 0));
}

unsafe fn wake_address32(address: u32, all: bool) {
    let address = address as *mut u8;
    unsafe {
        if all {
            mead_winapi::sync::WakeByAddressAll(address);
        } else {
            mead_winapi::sync::WakeByAddressSingle(address);
        }
    }
}

unsafe fn condition_variable32(name: &str, address: u32) -> u32 {
    use mead_winapi::sync;
    match name {
        "InitializeConditionVariable" if address != 0 => unsafe { (address as *mut u32).write_unaligned(0) },
        "WakeConditionVariable" => unsafe { sync::WakeConditionVariable(address as *mut usize) },
        "WakeAllConditionVariable" => unsafe { sync::WakeAllConditionVariable(address as *mut usize) },
        _ => {}
    }
    0
}

unsafe fn initialize_critical_section32(address: u32, spin: u32) {
    if address != 0 {
        unsafe {
            (address as *mut [u32; 6]).write_unaligned([0, u32::MAX, 0, 0, 0, 0]);
            k::set_critical_section_spin_count(address as *mut u8, spin, true);
        }
    }
}

unsafe fn shell_name32(allocations: &Mutex<Allocations>, path: Option<&str>, form: u32, output: u32) -> u32 {
    if output == 0 {
        return 0x8007_0057;
    }
    let output = output as *mut u32;
    unsafe { output.write_unaligned(0) };
    let Some(path) = path else { return 0x8007_0057 };
    let text = match mead_winapi::shell32::filesystem_display_name_text(path, form) {
        Ok(text) => text,
        Err(status) => return status as u32,
    };
    let units: Vec<_> = text.encode_utf16().chain([0]).collect();
    let address = low_allocate(allocations, units.len() * 2);
    if address == 0 {
        return 0x8007_000e;
    }
    unsafe {
        ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
        output.write_unaligned(address);
    }
    0
}

unsafe fn filesystem_pidl32(name: &str, args: &[u32], allocations: &Mutex<Allocations>) -> (u32, u32) {
    const INVALID: u32 = 0x8007_0057;
    let (count, output, mask, attributes) = match name {
        "SHParseDisplayName" => (5, args[2], args[3], args[4]),
        "SHILCreateFromPath" => {
            let mask = if args[2] == 0 { 0 } else { unsafe { (args[2] as *const u32).read_unaligned() } };
            (3, args[1], mask, args[2])
        }
        _ => (1, 0, 0, 0),
    };
    if count != 1 {
        if output == 0 { return (count, INVALID); }
        unsafe { (output as *mut u32).write_unaligned(0) };
        if attributes != 0 {
            unsafe { (attributes as *mut u32).write_unaligned(0) };
        }
    }
    let path = if name == "ILCreateFromPathA" {
        (args[0] != 0).then(|| unsafe { CStr::from_ptr(args[0] as *const i8) }.to_string_lossy().into_owned())
    } else {
        unsafe { mead_rt::wide_to_string(args[0] as *const u16) }
    };
    let Some(path) = path else { return (count, if count == 1 { 0 } else { INVALID }) };
    let (item, flags) = match mead_winapi::shell32::filesystem_pidl_from_path(&path, mask) {
        Ok(result) => result,
        Err(status) => return (count, if count == 1 { 0 } else { status as u32 }),
    };
    let address = low_allocate(allocations, item.len() * 2);
    if address == 0 {
        return (count, if count == 1 { 0 } else { 0x8007_000e });
    }
    unsafe { ptr::copy_nonoverlapping(item.as_ptr(), address as *mut u16, item.len()) };
    if count == 1 {
        return (1, address);
    }
    unsafe { (output as *mut u32).write_unaligned(address) };
    if attributes != 0 {
        unsafe { (attributes as *mut u32).write_unaligned(flags) };
    }
    (count, 0)
}

unsafe fn copy_pidl32(allocations: &Mutex<Allocations>, left: u32, right: u32, first: bool) -> u32 {
    if left == 0 && right == 0 {
        return 0;
    }
    let length = |address| {
        if address == 0 {
            return Some(0);
        }
        if first {
            let bytes = unsafe { (address as *const u16).read_unaligned() };
            return (bytes != 1).then_some(usize::from(bytes));
        }
        let size = unsafe { mead_winapi::shell32::ILGetSize(address as *const u16) };
        (size as usize).checked_sub(2)
    };
    let (Some(left_size), Some(right_size)) = (length(left), length(right)) else {
        return 0;
    };
    let size = left_size + right_size;
    if size > usize::from(u16::MAX) {
        return 0;
    }
    let output = low_allocate(allocations, size + 2);
    if output == 0 {
        return 0;
    }
    unsafe {
        let destination = output as *mut u8;
        if left_size != 0 {
            ptr::copy_nonoverlapping(left as *const u8, destination, left_size);
        }
        if right_size != 0 {
            ptr::copy_nonoverlapping(right as *const u8, destination.add(left_size), right_size);
        }
        destination.add(size).cast::<u16>().write_unaligned(0);
    }
    output
}

#[test]
fn x86_imm_context_dispatch_preserves_status_and_guest_pointer_width() {
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 96);
    assert_ne!(output, 0);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: "imm32.dll".into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }.unwrap()
    };
    let (arguments, context) = call("ImmCreateContext", &[]);
    assert_eq!(arguments, 0);
    assert_ne!(context, 0);
    assert_eq!(call("ImmSetOpenStatus", &[context, 1]), (2, 1));
    assert_eq!(call("ImmGetOpenStatus", &[context]), (1, 1));
    assert_eq!(call("ImmSetConversionStatus", &[context, 9, 2]), (3, 1));
    assert_eq!(call("ImmGetConversionStatus", &[context, output, output + 4]), (3, 1));
    assert_eq!(unsafe { (output as *const [u32; 3]).read_unaligned() }, [9, 2, 0]);
    let candidate = [3, 0x40, 10, 20, 1, 2, 3, 4, 0xabcd];
    unsafe { (output as *mut [u32; 9]).write_unaligned(candidate) };
    assert_eq!(call("ImmSetCandidateWindow", &[context, output]), (2, 1));
    unsafe { (output as *mut u8).write_bytes(0, 32) };
    assert_eq!(call("ImmGetCandidateWindow", &[context, 3, output]), (3, 1));
    assert_eq!(unsafe { (output as *const [u32; 9]).read_unaligned() }, candidate);
    let mut font = [0u8; 96];
    font[28] = b'A';
    font[92..].fill(0x5a);
    unsafe { (output as *mut [u8; 96]).write_unaligned(font) };
    assert_eq!(call("ImmSetCompositionFontA", &[context, output]), (2, 1));
    unsafe { (output as *mut u8).write_bytes(0xff, 92) };
    assert_eq!(call("ImmGetCompositionFontW", &[context, output]), (2, 1));
    assert_eq!(unsafe { (output as *const [u8; 96]).read_unaligned() }, font);
    assert_eq!(call("ImmDestroyContext", &[context]), (1, 1));
    assert_eq!(call("ImmGetConversionStatus", &[context, output, output + 4]), (3, 0));
}

#[test]
fn x86_find_text_uses_40_byte_request() {
    use mead_winapi::user32;
    for name in ["FindTextA", "FindTextW"] {
        let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
        let owner = unsafe {
            user32::CreateWindowExW(0, class.as_ptr(), ptr::null(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
        };
        assert_ne!(owner, 0);
        let allocations = Mutex::new(Allocations::default());
        let packet = low_allocate(&allocations, 56);
        assert_ne!(packet, 0);
        let find = packet + 40;
        let request = [40, owner as u32, 0, 1, find, 0, 8, 0, 0, 0];
        unsafe { (packet as *mut [u32; 10]).write_unaligned(request) };
        let import = Import { dll: "comdlg32.dll".into(), name: name.into() };
        let (count, hwnd) = unsafe { dispatch(&import, &[packet], 0, [0; 2], &allocations) }.unwrap();
        assert_eq!(count, 1);
        assert_ne!(hwnd, 0);
        let text = [b'X' as u16, 0];
        assert_eq!(unsafe { user32::SetDlgItemTextW(hwnd as usize, 0x480, text.as_ptr()) }, 1);
        user32::SendMessageW(hwnd as usize, 0x0111, 1, 0);
        if name.ends_with('A') {
            assert_eq!(unsafe { (find as *const [u8; 2]).read_unaligned() }, [b'X', 0]);
        } else {
            assert_eq!(unsafe { (find as *const [u16; 2]).read_unaligned() }, text);
        }
        assert_eq!(unsafe { ((packet + 12) as *const u32).read_unaligned() }, 9);
        assert_eq!(user32::DestroyWindow(owner), 1);
        assert_eq!(user32::IsWindow(hwnd as usize), 0);
        assert_eq!(unsafe { ((packet + 12) as *const u32).read_unaligned() }, 65);
    }
}

#[test]
fn x86_find_text_loads_template_from_tracked_global_memory() {
    use mead_winapi::user32;
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let owner = unsafe {
        user32::CreateWindowExW(0, class.as_ptr(), ptr::null(), 0, 0, 0, 16, 16, 0, 0, 0, 0)
    };
    assert_ne!(owner, 0);

    // A standard DLGTEMPLATE with a single edit control (edt1).
    let template = [
        0x0000u16, 0x80c8, 0, 0, 1, 0, 0, 100, 45, 0, 0, 'X' as u16, 0, 0,
        0, 0x5081, 0, 0, 5, 10, 80, 12, 0x480, 0xffff, 0x81, 0, 0,
    ];
    let allocations = Mutex::new(Allocations::default());
    let handle = low_allocate(&allocations, std::mem::size_of_val(&template));
    let packet = low_allocate(&allocations, 56);
    assert_ne!(handle, 0);
    assert_ne!(packet, 0);
    let buffer = packet + 40;
    unsafe {
        (handle as *mut [u16; 27]).write_unaligned(template);
        (packet as *mut [u32; 10]).write_unaligned([40, owner as u32, handle, 0x2001, buffer, 0, 8, 0, 0, 0]);
    }
    let import = Import { dll: "comdlg32.dll".into(), name: "FindTextW".into() };
    let (count, hwnd) = unsafe { dispatch(&import, &[packet], 0, [0; 2], &allocations) }.unwrap();
    assert_eq!(count, 1);
    assert_ne!(hwnd, 0, "CommDlgExtendedError={}", user32::CommDlgExtendedError());
    assert_ne!(user32::GetDlgItem(hwnd as usize, 0x480), 0);
    assert_eq!(user32::GetDlgItem(hwnd as usize, 1), 0);
    assert_eq!(user32::DestroyWindow(owner), 1);
}

#[test]
fn x86_display_config_uses_windows_path_and_mode_layouts() {
    let dll = "ext-ms-win-ntuser-sysparams-ext-l1-1-1.dll";
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 216);
    assert_ne!(output, 0);
    let call = |name: &str, args: &[u32]| {
        let import = Import { dll: dll.into(), name: name.into() };
        unsafe { dispatch(&import, args, 0, [0; 2], &allocations) }
    };
    assert_eq!(call("GetDisplayConfigBufferSizes", &[2, output, output + 4]), Some((3, 0)));
    assert_eq!(call("QueryDisplayConfig", &[2, output, output + 8, output + 4, output + 80, 0]), Some((6, 0)));
    let words = unsafe { (output as *const [u32; 54]).read_unaligned() };
    assert_eq!(words[..2], [1, 2]);
    assert_eq!(words[19], 1); // Path active.
    assert_eq!(words[20], 1); // Source mode.
    assert_eq!(words[36], 2); // Target mode.
    assert_eq!(words[52..], [0; 2]); // Output stops after two modes.
}

#[test]
fn shell_ordinal_aliases_use_the_existing_handlers() {
    let allocations = Mutex::new(Allocations::default());
    let buffer = low_allocate(&allocations, 8);
    assert_ne!(buffer, 0);
    let dll = "shcore.dll";
    let name = import_name(dll, &Symbol::Ordinal(172));
    assert_eq!(name, "PathBuildRootW");
    assert_eq!(mead_winapi::resolve_ordinal(dll, 172), mead_winapi::resolve_function(&name));
    let import = Import { dll: dll.into(), name };
    unsafe {
        assert_eq!(dispatch(&import, &[buffer, 2], 0, [0; 2], &allocations), Some((2, buffer)));
        assert_eq!((buffer as *const [u16; 4]).read(), [67, 58, 92, 0]);
    }
    assert_eq!(import_name("shlwapi.dll", &Symbol::Ordinal(16)), "SHCreateThread");
    assert_eq!(mead_winapi::resolve_ordinal("shlwapi.dll", 16), mead_winapi::resolve_function("SHCreateThread"));
}

#[test]
fn x86_shell_suffix_array_reads_four_byte_pointers() {
    let allocations = Mutex::new(Allocations::default());
    let address = low_allocate(&allocations, 32);
    assert_ne!(address, 0);
    let path = address + 8;
    let suffix = address + 24;
    let import = Import { dll: "shlwapi.dll".into(), name: "PathFindSuffixArrayW".into() };
    unsafe {
        (address as *mut [u32; 2]).write([0, suffix]);
        (path as *mut [u16; 4]).write([65, 46, 66, 0]);
        (suffix as *mut [u16; 3]).write([46, 66, 0]);
        assert_eq!(dispatch(&import, &[path, address, 2], 0, [0; 2], &allocations), Some((3, suffix)));
    }
}

#[test]
fn x86_shell_truncate_string_resolves_ordinal_162() {
    let allocations = Mutex::new(Allocations::default());
    let target = low_allocate(&allocations, 4);
    assert_ne!(target, 0);
    let dll = "shlwapi.dll";
    let import = Import { dll: dll.into(), name: import_name(dll, &Symbol::Ordinal(162)) };
    unsafe {
        (target as *mut [u8; 4]).write([b'a', 0xe2, 0x82, 0xac]);
        assert_eq!(dispatch(&import, &[target, 3], 0, [0; 2], &allocations), Some((2, 1)));
        assert_eq!((target as *const [u8; 4]).read(), [b'a', 0, 0x82, 0xac]);
    }
}

#[test]
fn x86_shell_kilobyte_format_reads_both_words_of_the_size() {
    let allocations = Mutex::new(Allocations::default());
    let address = low_allocate(&allocations, 32);
    assert_ne!(address, 0);
    let import = Import { dll: "shlwapi.dll".into(), name: "StrFormatKBSizeW".into() };
    unsafe {
        assert_eq!(dispatch(&import, &[0, 1, address, 16], 0, [0; 2], &allocations), Some((4, address)));
        assert_eq!(mead_rt::wide_to_string(address as *const u16).as_deref(), Some("4,194,304 KB"));
    }
}

#[test]
fn x86_shell_local_duplication_can_be_freed_with_local_free() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 4);
    assert_ne!(source, 0);
    let duplicate = Import { dll: "shlwapi.dll".into(), name: "StrDupW".into() };
    let free = Import { dll: "kernel32.dll".into(), name: "LocalFree".into() };
    unsafe {
        (source as *mut [u16; 2]).write([0xd800, 0]);
        let (_, address) = dispatch(&duplicate, &[source], 0, [0; 2], &allocations).unwrap();
        assert_ne!(address, 0);
        assert_ne!(address, source);
        assert_eq!((address as *const [u16; 2]).read(), [0xd800, 0]);
        assert_eq!(dispatch(&free, &[address], 0, [0; 2], &allocations), Some((1, 0)));
        assert!(!allocations.lock().unwrap().contains_key(&address));
    }
}

#[test]
fn x86_shell_copy_returns_the_guest_terminator_via_ordinal() {
    let allocations = Mutex::new(Allocations::default());
    let target = low_allocate(&allocations, 16);
    assert_ne!(target, 0);
    let source = target + 8;
    let import = Import {
        dll: "shlwapi.dll".into(),
        name: import_name("shlwapi.dll", &Symbol::Ordinal(400)),
    };
    unsafe {
        (target as *mut [u16; 3]).write([0xffff; 3]);
        (source as *mut [u16; 3]).write([65, 66, 0]);
        assert_eq!(dispatch(&import, &[target, source, 2], 0, [0; 2], &allocations), Some((3, target + 2)));
        assert_eq!((target as *const [u16; 3]).read(), [65, 0, 0xffff]);
    }
}

#[test]
fn x86_shell_cat_preserves_guest_pointer_and_terminates_within_capacity() {
    let allocations = Mutex::new(Allocations::default());
    let target = low_allocate(&allocations, 16);
    assert_ne!(target, 0);
    let source = target + 8;
    let import = Import { dll: "shlwapi.dll".into(), name: "StrCatBuffW".into() };
    unsafe {
        (target as *mut [u16; 4]).write([65, 0, 0, 0xeeee]);
        (source as *mut [u16; 3]).write([66, 67, 0]);
        assert_eq!(dispatch(&import, &[target, source, 3], 0, [0; 2], &allocations), Some((3, target)));
        assert_eq!((target as *const [u16; 4]).read(), [65, 66, 0, 0xeeee]);
    }
}

#[test]
fn x86_shell_ansi_search_returns_a_guest_byte_pointer() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 16);
    assert_ne!(source, 0);
    let needle = source + 8;
    let import = Import { dll: "shlwapi.dll".into(), name: "StrStrIA".into() };
    unsafe {
        (source as *mut [u8; 7]).write(*b"\xc3\xa9-ABC\0");
        (needle as *mut [u8; 4]).write(*b"abc\0");
        assert_eq!(
            dispatch(&import, &[source, needle], 0, [0; 2], &allocations),
            Some((2, source + 3)),
        );
    }
}

#[test]
fn x86_shell_wide_search_returns_a_guest_pointer() {
    let allocations = Mutex::new(Allocations::default());
    let source = low_allocate(&allocations, 16);
    assert_ne!(source, 0);
    let needle = source + 8;
    let import = Import { dll: "shlwapi.dll".into(), name: "StrStrNIW".into() };
    unsafe {
        (source as *mut [u16; 4]).write([88, 0x00c9, 90, 0]);
        (needle as *mut [u16; 3]).write([0x00e9, 122, 0]);
        let call = |starts| dispatch(&import, &[source, needle, starts], 0, [0; 2], &allocations);
        assert_eq!(call(1), Some((3, 0)));
        assert_eq!(call(2), Some((3, source + 2)));
    }
}

#[test]
fn x86_shell_execute_worker_writes_a_32_bit_error() {
    let import = Import {
        dll: "cmdext.dll".into(),
        name: import_name("cmdext.dll", &Symbol::Ordinal(11)),
    };
    let allocations = Mutex::new(Allocations::default());
    let output = low_allocate(&allocations, 12);
    assert_ne!(output, 0);
    let words = output as *mut [u32; 3];
    unsafe { words.write_unaligned([u32::MAX; 3]) };
    let args = [0, 0, 0, 0, 1, output, output + 4];
    assert_eq!(unsafe { dispatch(&import, &args, 0, [0; 2], &allocations) }, Some((7, 0)));
    assert_eq!(unsafe { words.read_unaligned() }, [u32::MAX, 31, u32::MAX]);
    assert_eq!(mead_rt::guest_last_error(), 1155);
}

#[test]
fn x86_shell_pidl_adapters_use_low_allocations_and_ordinal_imports() {
    let allocations = Mutex::new(Allocations::default());
    let input = low_allocate(&allocations, 8);
    assert_ne!(input, 0);
    unsafe { (input as *mut [u8; 8]).write([3, 0, 11, 3, 0, 22, 0, 0]) };
    let call = |ordinal, arguments: &[u32]| {
        let dll = "shell32.dll".to_owned();
        let name = import_name(&dll, &Symbol::Ordinal(ordinal));
        unsafe { dispatch(&Import { dll, name }, arguments, 0, [0; 2], &allocations) }.unwrap().1
    };
    assert_eq!(call(16, &[input]), input + 3);
    let single = call(154, &[0, input, 1]);
    assert_ne!(single, 0);
    assert_eq!(call(152, &[single]), 5);
    let appended = call(154, &[single, input + 3, 1]);
    assert_ne!(appended, 0);
    assert_eq!(call(21, &[appended, input]), 1);
    assert!(!allocations.lock().unwrap().contains_key(&single));
    let tail = call(154, &[0, input + 3, 1]);
    let prepended = call(154, &[tail, input, 0]);
    assert_ne!(prepended, 0);
    assert_eq!(call(21, &[prepended, input]), 1);
    assert!(!allocations.lock().unwrap().contains_key(&tail));
    call(155, &[appended]);
    call(155, &[prepended]);
    assert_eq!(call(153, &[input]), input + 3);
    let first = call(19, &[input]);
    assert_ne!(first, 0);
    assert_eq!(call(152, &[first]), 5);
    let combined = call(25, &[first, input + 3]);
    assert_ne!(combined, 0);
    assert_eq!(call(21, &[combined, input]), 1);
    assert_eq!(call(17, &[combined]), 1);
    assert_eq!(call(21, &[combined, first]), 1);
    let temp = std::env::temp_dir();
    let path: Vec<u16> = temp.to_string_lossy().encode_utf16().chain([0]).collect();
    let wide = low_allocate(&allocations, path.len() * 2);
    assert_ne!(wide, 0);
    unsafe { ptr::copy_nonoverlapping(path.as_ptr(), wide as *mut u16, path.len()) };
    let parsed = call(190, &[wide]);
    assert_ne!(parsed, 0);
    assert_eq!(unsafe { mead_winapi::shell32::item_path(parsed as *const u16) }.as_deref(), temp.to_str());
    for block in [first, combined, input, wide, parsed] {
        call(155, &[block]);
        assert!(!allocations.lock().unwrap().contains_key(&block));
    }
    let location = Import { dll: "shell32.dll".into(), name: "SHGetFolderLocation".into() };
    let output = low_allocate(&allocations, 8);
    unsafe {
        (output as *mut [u32; 2]).write([0, 0x1234_5678]);
        assert_eq!(dispatch(&location, &[0, 8, u32::MAX, 0, output], 0, [0; 2], &allocations), Some((5, 0)));
        let [pidl, guard] = (output as *const [u32; 2]).read();
        assert_ne!(pidl, 0);
        assert_eq!(guard, 0x1234_5678);
        assert!(mead_winapi::shell32::item_path(pidl as *const u16).unwrap().ends_with(r"Windows\Recent"));
        let display = Import { dll: "shell32.dll".into(), name: "SHGetNameFromIDList".into() };
        assert_eq!(dispatch(&display, &[pidl, 0, output], 0, [0; 2], &allocations), Some((3, 0)));
        let [name, guard] = (output as *const [u32; 2]).read();
        assert_eq!(guard, 0x1234_5678);
        assert_eq!(mead_rt::wide_to_string(name as *const u16).as_deref(), Some("Recent"));
        assert_eq!(dispatch(&display, &[pidl, 0xffff_ffff, output], 0, [0; 2], &allocations), Some((3, 0x8000_4001)));
        assert_eq!((output as *const u32).read(), 0);
        assert_eq!(dispatch(&location, &[0, 8, 0, 1, output], 0, [0; 2], &allocations), Some((5, 0x8007_0057)));
        assert_eq!((output as *const u32).read(), 0);
    }

}

fn is_etw_provider_dll(dll: &str) -> bool {
    dll.eq_ignore_ascii_case("advapi32.dll")
        || dll.eq_ignore_ascii_case("sechost.dll")
        || dll.eq_ignore_ascii_case("ntdll.dll")
        || dll.get(..29).is_some_and(|prefix| prefix.eq_ignore_ascii_case("api-ms-win-eventing-provider-"))
}

unsafe fn dispatch(
    import: &Import,
    a: &[u32],
    image: u32,
    command_line: [u32; 2],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    let dll = &import.dll;
    macro_rules! call {
        ($count:literal, $func:path $(, $idx:literal)*) => {
            {
                #[allow(unused_unsafe)]
                let result = unsafe { $func($(a[$idx] as usize as _),*) };
                ($count, result as usize as u32)
            }
        };
    }
    if dll.eq_ignore_ascii_case("api-ms-win-core-synch-l1-2-0.dll") {
        return match import.name.as_str() {
            "WaitOnAddress" => Some(call!(4, mead_winapi::sync::WaitOnAddress, 0, 1, 2, 3)),
            "WakeByAddressSingle" | "WakeByAddressAll" => {
                unsafe { wake_address32(a[0], import.name.ends_with("All")) };
                Some((1, 0))
            }
            _ => None,
        };
    }
    let native = dll.eq_ignore_ascii_case("ntdll.dll");
    let once_operation = if native {
        import.name.strip_prefix("RtlRunOnce")
    } else if dll.eq_ignore_ascii_case("kernel32.dll") {
        import.name.strip_prefix("InitOnce")
    } else {
        None
    };
    if let Some(operation) = once_operation {
        use mead_winapi::sync;
        let once = a[0] as *mut u8;
        let status = |result: Result<(), u32>| match result {
            Ok(()) => u32::from(!native),
            Err(error) if native => sync::run_once_status(error),
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                0
            }
        };
        return Some(match operation {
            "Initialize" => {
                if a[0] != 0 {
                    unsafe { once.cast::<u32>().write_unaligned(0) };
                }
                (1, 0)
            }
            "Complete" => (3, status(unsafe { sync::complete_init_once(once, a[1], a[2] as usize, true) })),
            "BeginInitialize" => {
                let count = if native { 3 } else { 4 };
                if !native && a[2] == 0 {
                    return Some((count, status(Err(87))));
                }
                let value = unsafe { sync::begin_init_once(once, a[1], true) };
                let result = match value {
                    Err(error) => status(Err(error)),
                    Ok(value) => {
                        if !native {
                            unsafe { (a[2] as *mut u32).write_unaligned(u32::from(value.is_none())) };
                        }
                        let context = a[count as usize - 1];
                        if let (Some(value), false) = (value, context == 0) {
                            unsafe { (context as *mut u32).write_unaligned(value as u32) };
                        }
                        if native && value.is_none() { 0x103 } else { status(Ok(())) }
                    }
                };
                (count, result)
            }
            _ => return None,
        });
    }

    if native || dll.eq_ignore_ascii_case("kernel32.dll") {
        use mead_winapi::{ntdll, sync};
        let name = if native {
            import.name.strip_prefix("Rtl").unwrap_or("")
        } else {
            import.name.as_str()
        };
        let lock = || a[0] as *mut u32;
        let operation: Option<unsafe fn(*mut u32)> = match name {
            "InitializeSRWLock" => Some(sync::initialize_srw_lock32),
            "AcquireSRWLockExclusive" => Some(sync::acquire_srw_exclusive32),
            "AcquireSRWLockShared" => Some(sync::acquire_srw_shared32),
            "ReleaseSRWLockExclusive" => Some(sync::release_srw_exclusive32),
            "ReleaseSRWLockShared" => Some(sync::release_srw_shared32),
            _ => None,
        };
        if let Some(operation) = operation {
            unsafe { operation(lock()) };
            return Some((1, 0));
        }
        match name {
            "TryAcquireSRWLockExclusive" => return Some((1, u32::from(unsafe { sync::try_acquire_srw_exclusive32(lock()) }))),
            "TryAcquireSRWLockShared" => return Some((1, u32::from(unsafe { sync::try_acquire_srw_shared32(lock()) }))),
            "SleepConditionVariableSRW" => {
                let wait = |millis| unsafe {
                    sync::sleep_condition_variable_srw32(lock(), a[1] as *mut u32, millis, a[3])
                };
                let result = if native {
                    let millis = unsafe { ntdll::wait_timeout_millis(a[2] as *const i64) };
                    ntdll::win32_wait_status(|| wait(millis))
                } else {
                    wait(a[2])
                };
                return Some((4, result as u32));
            }
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("powrprof.dll") {
        match import.name.as_str() {
            "GetPwrCapabilities" => return Some((1, unsafe { k::GetPwrCapabilities(a[0] as *mut u8) } as u32)),
            "IsPwrHibernateAllowed" => return Some(call!(0, k::IsPwrHibernateAllowed)),
            "IsPwrShutdownAllowed" => return Some(call!(0, k::IsPwrShutdownAllowed)),
            "IsPwrSuspendAllowed" => return Some(call!(0, k::IsPwrSuspendAllowed)),
            "PowerDeterminePlatformRole" => return Some(call!(0, k::PowerDeterminePlatformRole)),
            "PowerDeterminePlatformRoleEx" => return Some(call!(1, k::PowerDeterminePlatformRoleEx, 0)),
            _ => {}
        }
    }
    if (dll.eq_ignore_ascii_case("powrprof.dll") && import.name == "CallNtPowerInformation")
        || (dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "NtPowerInformation")
    {
        return Some(call!(5, k::CallNtPowerInformation32, 0, 1, 2, 3, 4));
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") {
        match import.name.as_str() {
            "NtQuerySystemInformation" => return Some((4, unsafe {
                mead_winapi::ntdll::query_system_information(
                    a[0], a[1] as *mut u8, a[2], a[3] as *mut u32, true,
                ) as u32
            })),
            "NtQuerySystemInformationEx" => return Some((6, unsafe {
                mead_winapi::ntdll::query_system_information_ex(
                    a[0], a[1] as *const u8, a[2], a[3] as *mut u8, a[4], a[5] as *mut u32, true,
                ) as u32
            })),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "NtQueryInformationProcess" {
        if a[1] == 0 {
            let status = unsafe {
                mead_winapi::ntdll::query_basic_process_information(
                    x86_handle(a[0]), a[2] as *mut u8, a[3], a[4] as *mut u32, true,
                    TEB32_PEB.get() as usize,
                )
            };
            return Some((5, status as u32));
        }
        let status = unsafe {
            mead_winapi::ntdll::query_process_information_linux(
                x86_handle(a[0]), a[1], a[2] as *mut u8, a[3], a[4] as *mut u32, true,
            )
        };
        return status.map(|status| (5, status as u32));
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") && import.name == "NtSetInformationProcess" {
        let status = if a[1] == 21 {
            unsafe { mead_winapi::ntdll::set_process_affinity_information(x86_handle(a[0]), a[2] as *const u8, a[3], true) }
        } else if matches!(a[1], 12 | 18) {
            unsafe { mead_winapi::ntdll::NtSetInformationProcess(x86_handle(a[0]), a[1], a[2] as *const u8, a[3]) }
        } else {
            0xc000_0003u32 as i32 // STATUS_INVALID_INFO_CLASS
        };
        return Some((4, status as u32));
    }
    if dll.eq_ignore_ascii_case("psapi.dll") || dll.eq_ignore_ascii_case("kernel32.dll") {
        match import.name.as_str() {
            "GetProcessImageFileNameW" | "K32GetProcessImageFileNameW" => return Some((3, unsafe {
                k::GetProcessImageFileNameW(x86_handle(a[0]), a[1] as *mut u16, a[2])
            })),
            "GetProcessImageFileNameA" | "K32GetProcessImageFileNameA" => return Some((3, unsafe {
                k::GetProcessImageFileNameA(x86_handle(a[0]), a[1] as *mut u8, a[2])
            })),
            _ => {}
        }
    }
    if (dll.eq_ignore_ascii_case("psapi.dll") && import.name == "GetPerformanceInfo")
        || (dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "K32GetPerformanceInfo")
    {
        return Some(call!(2, k::GetPerformanceInfo32, 0, 1));
    }
    if (dll.eq_ignore_ascii_case("psapi.dll") && import.name == "GetProcessMemoryInfo")
        || (dll.eq_ignore_ascii_case("kernel32.dll") && import.name == "K32GetProcessMemoryInfo")
    {
        return Some((3, unsafe {
            k::GetProcessMemoryInfo32(x86_handle(a[0]), a[1] as *mut u8, a[2]) as u32
        }));
    }
    if import.name == "IsTextUnicode"
        && (dll.eq_ignore_ascii_case("advapi32.dll") || dll.eq_ignore_ascii_case("kernel32.dll"))
    {
        return Some(call!(3, k::IsTextUnicode, 0, 1, 2));
    }
    if dll.eq_ignore_ascii_case("normaliz.dll") || dll.eq_ignore_ascii_case("kernel32.dll") {
        match import.name.as_str() {
            "IdnToNameprepUnicode" => return Some(call!(5, k::IdnToNameprepUnicode, 0, 1, 2, 3, 4)),
            "IdnToAscii" => return Some(call!(5, k::IdnToAscii, 0, 1, 2, 3, 4)),
            "IdnToUnicode" => return Some(call!(5, k::IdnToUnicode, 0, 1, 2, 3, 4)),
            "NormalizeString" => return Some(call!(5, k::NormalizeString, 0, 1, 2, 3, 4)),
            "IsNormalizedString" => return Some(call!(3, k::IsNormalizedString, 0, 1, 2)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("kernel32.dll") {
        return Some(match import.name.as_str() {
            "WaitOnAddress" => call!(4, mead_winapi::sync::WaitOnAddress, 0, 1, 2, 3),
            "WakeByAddressSingle" | "WakeByAddressAll" => {
                unsafe { wake_address32(a[0], import.name.ends_with("All")) };
                (1, 0)
            }
            "InitializeConditionVariable" | "WakeConditionVariable" | "WakeAllConditionVariable" => {
                (1, unsafe { condition_variable32(&import.name, a[0]) })
            }
            "SleepConditionVariableCS" => (3, unsafe {
                mead_winapi::sync::sleep_condition_variable_cs32(a[0] as *mut u32, a[1] as *mut u8, a[2]) as u32
            }),
            "InitializeCriticalSection" | "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" => {
                let count = match import.name.as_str() {
                    "InitializeCriticalSectionEx" => 3,
                    "InitializeCriticalSectionAndSpinCount" => 2,
                    _ => 1,
                };
                let spin = if count > 1 { a[1] } else { 0 };
                unsafe { initialize_critical_section32(a[0], spin) };
                (count, u32::from(count > 1))
            }
            "TryEnterCriticalSection" => call!(1, k::TryEnterCriticalSection, 0),
            "SetCriticalSectionSpinCount" => (2, unsafe {
                k::set_critical_section_spin_count(a[0] as *mut u8, a[1], true)
            }),
            "EnterCriticalSection" | "LeaveCriticalSection" | "DeleteCriticalSection" => {
                let cs = a[0] as *mut u8;
                match import.name.as_str() {
                    "EnterCriticalSection" => k::EnterCriticalSection(cs),
                    "LeaveCriticalSection" => k::LeaveCriticalSection(cs),
                    _ => k::DeleteCriticalSection(cs),
                }
                (1, 0)
            }
            "GetStartupInfoW" => {
                let mut info = [0u32; 17];
                info[0] = 68;
                info[15] = unsafe { k::GetStdHandle(-11) } as u32;
                info[14] = unsafe { k::GetStdHandle(-10) } as u32;
                info[16] = unsafe { k::GetStdHandle(-12) } as u32;
                unsafe { (a[0] as *mut [u32; 17]).write_unaligned(info) };
                (1, 0)
            }
            "GetProcessPreferredUILanguages" => call!(4, k::GetProcessPreferredUILanguages, 0, 1, 2, 3),
            "GetUserPreferredUILanguages" => call!(4, k::GetUserPreferredUILanguages, 0, 1, 2, 3),
            "GetSystemPreferredUILanguages" => call!(4, k::GetSystemPreferredUILanguages, 0, 1, 2, 3),
            "SetProcessPreferredUILanguages" => call!(3, k::SetProcessPreferredUILanguages, 0, 1, 2),
            "GetThreadPreferredUILanguages" => call!(4, k::GetThreadPreferredUILanguages, 0, 1, 2, 3),
            "SetThreadPreferredUILanguages" => call!(3, k::SetThreadPreferredUILanguages, 0, 1, 2),
            "GetSystemTimes" => call!(3, k::GetSystemTimes, 0, 1, 2),
            "QueryThreadCycleTime" => (2, unsafe {
                k::QueryThreadCycleTime(x86_handle(a[0]), a[1] as *mut u64) as u32
            }),
            "QueryProcessCycleTime" => (2, unsafe {
                k::QueryProcessCycleTime(x86_handle(a[0]), a[1] as *mut u64) as u32
            }),
            "GetThreadTimes" => (5, unsafe {
                k::GetThreadTimes(x86_handle(a[0]), a[1] as *mut u64, a[2] as *mut u64,
                    a[3] as *mut u64, a[4] as *mut u64) as u32
            }),
            "QueryFullProcessImageNameW" => (4, unsafe {
                k::QueryFullProcessImageNameW(x86_handle(a[0]), a[1], a[2] as *mut u16, a[3] as *mut u32) as u32
            }),
            "QueryFullProcessImageNameA" => (4, unsafe {
                k::QueryFullProcessImageNameA(x86_handle(a[0]), a[1], a[2] as *mut u8, a[3] as *mut u32) as u32
            }),
            "GetProcessIoCounters" => (2, unsafe {
                k::GetProcessIoCounters(x86_handle(a[0]), a[1] as *mut [u64; 6]) as u32
            }),
            "GetProcessTimes" => (5, unsafe {
                k::GetProcessTimes(x86_handle(a[0]), a[1] as *mut u64, a[2] as *mut u64,
                    a[3] as *mut u64, a[4] as *mut u64) as u32
            }),
            "GetSystemPowerStatus" => call!(1, k::GetSystemPowerStatus, 0),
            "GlobalMemoryStatusEx" => call!(1, k::GlobalMemoryStatusEx32, 0),
            "GlobalMemoryStatus" => {
                unsafe { k::GlobalMemoryStatus32(a[0] as *mut u8) };
                (1, 0)
            }
            "GetSystemInfo" | "GetNativeSystemInfo" => {
                let cpus = k::x86_processor_count();
                let native = import.name == "GetNativeSystemInfo";
                let info = [
                    if native { 9 } else { 0 },
                    4096,
                    65536,
                    k::X86_MAX_APPLICATION_ADDRESS,
                    u32::MAX >> (32 - cpus),
                    cpus,
                    if native { 8664 } else { 586 },
                    65536,
                    6,
                ];
                unsafe { (a[0] as *mut [u32; 9]).write_unaligned(info) };
                (1, 0)
            }
            "VirtualAlloc" => {
                let mut allocations = allocations.lock().unwrap();
                if a[0] != 0 && a[2] == 0x1000 {
                    let found = allocations.range_for(a[0], a[1]);
                    if found {
                        return Some((4, a[0]));
                    }
                }
                let address = ExecutableMapping::allocate_x86(a[1] as usize, a[0])
                    .ok()
                    .filter(|mapping| a[0] == 0 || mapping.base() as u32 == a[0])
                    .map_or(0, |mapping| {
                        let address = mapping.base() as u32;
                        allocations.insert(address, mapping, a[1] as usize);
                        address
                    });
                (4, address)
            }
            "VirtualFree" => {
                let mut allocations = allocations.lock().unwrap();
                let result = match a[2] {
                    0x8000 if a[1] == 0 => allocations.remove(&a[0]).is_some(),
                    0x4000 => allocations.range_for(a[0], a[1]),
                    _ => false,
                };
                (3, result.into())
            }
            "VirtualQuery" | "VirtualQueryEx" => {
                let extra = usize::from(import.name == "VirtualQueryEx");
                let address = a[extra] & !0xfff;
                let output = a[extra + 1];
                let required = 28;
                if output == 0 || a[extra + 2] < required {
                    mead_rt::set_guest_last_error(87);
                    return Some((3 + extra as u32, 0));
                }
                let allocations = allocations.lock().unwrap();
                let image_end = image + mead_rt::guest_image_size() as u32;
                let region = allocations
                    .blocks
                    .iter()
                    .find_map(|(&base, allocation)| {
                        let end = base + allocation.mapping.size() as u32;
                        (address >= base && address < end).then_some((base, end, 0x20000))
                    })
                    .or_else(|| {
                        (address >= image && address < image_end)
                            .then_some((image, image_end, 0x1000000))
                    });
                let info = if let Some((base, end, kind)) = region {
                    [address, base, 4, end - address, 0x1000, 4, kind]
                } else {
                    let next = allocations
                        .blocks
                        .keys()
                        .copied()
                        .chain([image, 0x80000000])
                        .filter(|&base| base > address)
                        .min()
                        .unwrap_or(0);
                    if next == 0 {
                        mead_rt::set_guest_last_error(87);
                        return Some((3 + extra as u32, 0));
                    }
                    [address, 0, 0, next - address, 0x10000, 0, 0]
                };
                unsafe { (output as *mut [u32; 7]).write_unaligned(info) };
                (3 + extra as u32, required)
            }
            "VirtualProtect" => call!(4, k::VirtualProtect, 0, 1, 2, 3),
            "GetProcessHeap" => (0, X86_PROCESS_HEAP),
            "GetProcessHeaps" => (2, unsafe { allocations.lock().unwrap().list_heaps(a[0], a[1] as *mut u32) }),
            "HeapValidate" => (3, allocations.lock().unwrap().validate_heap(a[0], a[2]).into()),
            "HeapCreate" => (3, allocations.lock().unwrap().create_heap(a[0], a[1] as usize, a[2] as usize)),
            "HeapDestroy" => (1, allocations.lock().unwrap().destroy_heap(a[0]).into()),
            "HeapAlloc" => (3, allocations.lock().unwrap().allocate_heap(a[0], a[2] as usize)),
            "LocalAlloc" | "GlobalAlloc" => (2, low_allocate(allocations, a[1] as usize)),
            "HeapSize" => (
                3,
                allocations.lock().unwrap().get_heap(a[0], a[2])
                    .map_or(u32::MAX, |allocation| allocation.requested as u32),
            ),
            "HeapReAlloc" => (4, reallocate_heap(allocations, a[0], a[2], a[3] as usize, a[1])),
            "HeapFree" => (3, allocations.lock().unwrap().remove_heap(a[0], a[2]).is_some().into()),
            "LocalFree" => (
                1,
                if a[0] == 0 || allocations.lock().unwrap().remove(&a[0]).is_some() {
                    0
                } else {
                    a[0]
                },
            ),
            "GetCPInfoExA" => call!(3, k::GetCPInfoExA, 0, 1, 2),
            "IsDBCSLeadByte" => call!(1, k::IsDBCSLeadByte, 0),
            "IsDBCSLeadByteEx" => call!(2, k::IsDBCSLeadByteEx, 0, 1),
            "GetCPInfoExW" => call!(3, k::GetCPInfoExW, 0, 1, 2),
            "GetCPInfo" => call!(2, k::GetCPInfo, 0, 1),
            "GetTempPath2W" => call!(2, k::GetTempPath2W, 0, 1),
            "SetThreadDescription" => (2, unsafe { k::SetThreadDescription(x86_handle(a[0]), a[1] as *const u16) } as u32),
            "SuspendThread" => (1, k::SuspendThread(x86_handle(a[0]))),
            "OutputDebugStringW" => {
                unsafe { k::OutputDebugStringW(a[0] as *const u16) };
                (1, 0)
            }
            "CreateWaitableTimerExW" => (4, unsafe {
                mead_winapi::sync::CreateWaitableTimerExW(ptr::null(), a[1] as *const u16, a[2], a[3])
            } as u32),
            "SetWaitableTimer" => {
                let due = (a[1] != 0).then(|| unsafe { (a[1] as *const i64).read_unaligned() });
                let due = due.as_ref().map_or(ptr::null(), |value| value as *const i64);
                (6, unsafe {
                    mead_winapi::sync::SetWaitableTimer(x86_handle(a[0]), due, a[2], a[3] as usize,
                        a[4] as *mut u8, a[5] as i32)
                } as u32)
            }
            "FormatMessageW" | "FormatMessageA" => (7, unsafe { format_message32(allocations, a, import.name.ends_with('W')) }),
            "SwitchToThread" => call!(0, k::SwitchToThread),
            "GetThreadUILanguage" => call!(0, k::GetThreadUILanguage),
            "SetThreadUILanguage" => call!(1, k::SetThreadUILanguage, 0),
            "GetUserDefaultLangID" | "GetSystemDefaultUILanguage" => {
                call!(0, k::GetUserDefaultUILanguage)
            }
            "GetDateFormatA" => call!(6, k::GetDateFormatA, 0, 1, 2, 3, 4, 5),
            "GetDateFormatEx" => call!(7, k::GetDateFormatEx, 0, 1, 2, 3, 4, 5, 6),
            "GetTimeFormatA" => call!(6, k::GetTimeFormatA, 0, 1, 2, 3, 4, 5),
            "GetTimeFormatEx" => call!(6, k::GetTimeFormatEx, 0, 1, 2, 3, 4, 5),
            "GetDateFormatW" => call!(6, k::GetDateFormatW, 0, 1, 2, 3, 4, 5),
            "GetTimeFormatW" => call!(6, k::GetTimeFormatW, 0, 1, 2, 3, 4, 5),
            "CompareStringOrdinal" => call!(5, k::CompareStringOrdinal, 0, 1, 2, 3, 4),
            "FindStringOrdinal" => call!(6, k::FindStringOrdinal, 0, 1, 2, 3, 4, 5),
            "FindNLSString" => call!(7, k::FindNLSString, 0, 1, 2, 3, 4, 5, 6),
            "CompareStringA" => {
                let wide = |address: u32, length: i32| -> Option<Vec<u16>> {
                    if address == 0 || length < -1 { return None; }
                    let pointer = address as *const u8;
                    let bytes = unsafe {
                        if length == -1 { CStr::from_ptr(pointer.cast()).to_bytes() }
                        else { std::slice::from_raw_parts(pointer, length as usize) }
                    };
                    Some(String::from_utf8_lossy(bytes).encode_utf16().collect())
                };
                let (Some(first), Some(second)) = (wide(a[2], a[3] as i32), wide(a[4], a[5] as i32)) else {
                    mead_rt::set_guest_last_error(87);
                    return Some((6, 0));
                };
                (6, unsafe {
                    k::CompareStringOrdinal(first.as_ptr(), first.len() as i32,
                        second.as_ptr(), second.len() as i32, (a[1] & 1) as i32) as u32
                })
            }
            "CompareStringW" => (6, unsafe {
                k::CompareStringOrdinal(
                    a[2] as *const u16,
                    a[3] as i32,
                    a[4] as *const u16,
                    a[5] as i32,
                    (a[1] & 1) as i32,
                )
            } as u32),
            "TlsAlloc" => call!(0, k::TlsAlloc),
            "TlsFree" => call!(1, k::TlsFree, 0),
            "IsValidCodePage" => call!(1, k::IsValidCodePage, 0),
            "GetOEMCP" => call!(0, k::GetOEMCP),
            "SetThreadpoolTimer" => {
                unsafe { k::SetThreadpoolTimer(a[0] as usize, a[1] as *const u8, a[2], a[3]) };
                (4, 0)
            }
            "SetThreadpoolTimerEx" => call!(4, k::SetThreadpoolTimerEx, 0, 1, 2, 3),
            "IsThreadpoolTimerSet" => call!(1, k::IsThreadpoolTimerSet, 0),
            "WaitForThreadpoolTimerCallbacks" => {
                k::WaitForThreadpoolTimerCallbacks(a[0] as usize, a[1] as i32);
                (2, 0)
            }
            "CloseThreadpoolTimer" => {
                k::CloseThreadpoolTimer(a[0] as usize);
                (1, 0)
            }
            "SetFileApisToANSI" => {
                k::SetFileApisToANSI();
                (0, 0)
            }
            "SetFileApisToOEM" => {
                k::SetFileApisToOEM();
                (0, 0)
            }
            "AreFileApisANSI" => call!(0, k::AreFileApisANSI),
            "EncodePointer" => call!(1, k::EncodePointer, 0),
            "DecodePointer" => call!(1, k::DecodePointer, 0),
            "HeapQueryInformation" => {
                let valid = allocations.lock().unwrap().validate_heap(a[0], 0);
                let result = unsafe { k::query_heap_information(valid, a[1], a[2] as *mut u8, a[3] as usize) };
                if a[4] != 0 && a[1] == 0 && matches!(result, Ok(()) | Err(122)) {
                    unsafe { (a[4] as *mut u32).write_unaligned(4) };
                }
                (5, k::heap_information_result(result) as u32)
            }
            "HeapSetInformation" => {
                let valid = allocations.lock().unwrap().validate_heap(a[0], 0);
                let result = unsafe { k::set_heap_information(a[0] == 0, valid, a[1], a[2] as *const u8, a[3] as usize) };
                (4, k::heap_information_result(result) as u32)
            }
            "InterlockedPushEntrySList" if a[0] != 0 && a[0] % 8 == 0 && a[1] != 0 => {
                use std::sync::atomic::{AtomicU64, Ordering};
                let header = unsafe { &*(a[0] as *const AtomicU64) };
                let entry = a[1] as *mut u32;
                let previous = header.try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                    unsafe { entry.write_unaligned(value as u32) };
                    let depth = ((value >> 32) as u16).wrapping_add(1);
                    let sequence = ((value >> 48) as u16).wrapping_add(1);
                    Some((u64::from(sequence) << 48) | (u64::from(depth) << 32) | u64::from(a[1]))
                }).unwrap();
                (2, previous as u32)
            }
            "InterlockedFlushSList" if a[0] != 0 && a[0] % 8 == 0 => {
                use std::sync::atomic::{AtomicU64, Ordering};
                let header = unsafe { &*(a[0] as *const AtomicU64) };
                let previous = header.try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                    let sequence = ((value >> 48) as u16).wrapping_add(1);
                    Some(u64::from(sequence) << 48)
                }).unwrap();
                (1, previous as u32)
            }
            "InitializeSListHead" => {
                unsafe { (a[0] as *mut u64).write_unaligned(0) };
                (1, 0)
            }
            "TlsGetValue" => call!(1, k::TlsGetValue, 0),
            "TlsSetValue" => call!(2, k::TlsSetValue, 0, 1),
            "DeviceIoControl" => call!(8, k::DeviceIoControl, 0, 1, 2, 3, 4, 5, 6, 7),
            "GetCompressedFileSizeA" => call!(2, f::GetCompressedFileSizeA, 0, 1),
            "GetCompressedFileSizeW" => call!(2, f::GetCompressedFileSizeW, 0, 1),
            "GetFileSizeEx" => call!(2, f::GetFileSizeEx, 0, 1),
            "FindResourceW" | "FindResourceA" | "FindResourceExW" | "FindResourceExA" => {
                let (count, resource) = unsafe {
                    let module = a[0] as usize;
                    match import.name.as_str() {
                        "FindResourceExW" => (4, k::FindResourceExW(module, a[1] as *const u16, a[2] as *const u16, a[3] as u16)),
                        "FindResourceExA" => (4, k::FindResourceExA(module, a[1] as *const u8, a[2] as *const u8, a[3] as u16)),
                        "FindResourceW" => (3, k::FindResourceW(module, a[1] as *const u16, a[2] as *const u16)),
                        _ => (3, k::FindResourceA(module, a[1] as *const u8, a[2] as *const u8)),
                    }
                };
                let size = k::SizeofResource(a[0] as usize, resource);
                let address = if resource == 0 {
                    0
                } else {
                    low_allocate(allocations, size as usize)
                };
                if address != 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            resource as *const u8,
                            address as *mut u8,
                            size as usize,
                        )
                    };
                }
                (count, address)
            }
            "SizeofResource" => (
                2,
                allocations
                    .lock()
                    .unwrap()
                    .get(&a[1])
                    .map_or(0, |m| m.requested as u32),
            ),
            "LoadResource" => (2, a[1]),
            "LockResource" => (1, a[0]),
            "GetCurrentProcessId" => call!(0, k::GetCurrentProcessId),
            "GetThreadPriority" => (1, k::GetThreadPriority(x86_handle(a[0])) as u32),
            "GetPriorityClass" => (1, k::GetPriorityClass(x86_handle(a[0]))),
            "SetPriorityClass" => (2, k::SetPriorityClass(x86_handle(a[0]), a[1]) as u32),
            "SetThreadPriority" => (2, k::SetThreadPriority(x86_handle(a[0]), a[1] as i32) as u32),
            "FileTimeToLocalFileTime" => call!(2, k::FileTimeToLocalFileTime, 0, 1),
            "LocalFileTimeToFileTime" => call!(2, k::LocalFileTimeToFileTime, 0, 1),
            "FileTimeToSystemTime" => call!(2, k::FileTimeToSystemTime, 0, 1),
            "IsDebuggerPresent" => call!(0, k::IsDebuggerPresent),
            "GetLogicalDrives" => call!(0, f::GetLogicalDrives),
            "GetCurrentDirectoryW" => call!(2, f::GetCurrentDirectoryW, 0, 1),
            "FlushFileBuffers" => call!(1, f::FlushFileBuffers, 0),
            "ReleaseMutex" => call!(1, mead_winapi::sync::ReleaseMutex, 0),
            "EnumDynamicTimeZoneInformation" => call!(2, k::EnumDynamicTimeZoneInformation, 0, 1),
            "GetDynamicTimeZoneInformationEffectiveYears" => call!(3, k::GetDynamicTimeZoneInformationEffectiveYears, 0, 1, 2),
            "GetDynamicTimeZoneInformation" => call!(1, k::GetDynamicTimeZoneInformation, 0),
            "GetTimeZoneInformationForYear" => call!(3, k::GetTimeZoneInformationForYear, 0, 1, 2),
            "GetTimeZoneInformation" => call!(1, k::GetTimeZoneInformation, 0),
            "GetSystemTimeAsFileTime" => {
                unsafe { k::GetSystemTimeAsFileTime(a[0] as *mut u64) };
                (1, 0)
            }
            "OpenMutexA" => call!(3, mead_winapi::sync::OpenMutexA, 0, 1, 2),
            "OpenMutexW" => call!(3, mead_winapi::sync::OpenMutexW, 0, 1, 2),
            "CreateMutexA" => call!(3, mead_winapi::sync::CreateMutexA, 0, 1, 2),
            "CreateMutexW" => call!(3, mead_winapi::sync::CreateMutexW, 0, 1, 2),
            "CreateMutexExA" => call!(4, mead_winapi::sync::CreateMutexExA, 0, 1, 2, 3),
            "CreateMutexExW" => call!(4, mead_winapi::sync::CreateMutexExW, 0, 1, 2, 3),
            "FreeResource" => call!(1, k::FreeResource, 0),
            "GlobalAddAtomW" | "GlobalFindAtomW" => (1, unsafe {
                atoms::add_or_find(a[0], import.name == "GlobalAddAtomW")
            }),
            "GlobalDeleteAtom" => (1, atoms::delete(a[0] & 0xffff)),
            "GetEnvironmentVariableW" => call!(3, k::GetEnvironmentVariableW, 0, 1, 2),
            "NeedCurrentDirectoryForExePathW" => call!(1, k::NeedCurrentDirectoryForExePathW, 0),
            "SetEnvironmentStringsW" => call!(1, f::SetEnvironmentStringsW, 0),
            "GetComputerNameA" => call!(2, k::GetComputerNameA, 0, 1),
            "GetComputerNameW" => call!(2, k::GetComputerNameW, 0, 1),
            "GetACP" => call!(0, k::GetACP),
            "GetVersion" => call!(0, k::GetVersion),
            "SetLastError" => call!(1, k::SetLastError, 0),
            "QueryPerformanceFrequency" => call!(1, k::QueryPerformanceFrequency, 0),
            "IsProcessorFeaturePresent" => call!(1, k::IsProcessorFeaturePresent, 0),
            "QueryPerformanceCounter" => call!(1, k::QueryPerformanceCounter, 0),
            "GetCurrentProcessorNumber" => call!(0, k::GetCurrentProcessorNumber32),
            "GetCurrentProcessorNumberEx" => {
                unsafe { k::GetCurrentProcessorNumberEx32(a[0] as *mut u8) };
                (1, 0)
            }
            "GetActiveProcessorCount" | "GetMaximumProcessorCount" => call!(1, k::GetActiveProcessorCount32, 0),
            "GetActiveProcessorGroupCount" | "GetMaximumProcessorGroupCount" => call!(0, k::GetActiveProcessorGroupCount),
            "GetProcessAffinityMask" => (3, unsafe {
                k::GetProcessAffinityMask32(x86_handle(a[0]), a[1] as *mut u32, a[2] as *mut u32) as u32
            }),
            "SetProcessAffinityMask" => (2, k::SetProcessAffinityMask32(x86_handle(a[0]), a[1]) as u32),
            "GetProcessGroupAffinity" => (3, unsafe {
                k::GetProcessGroupAffinity(x86_handle(a[0]), a[1] as *mut u16, a[2] as *mut u16) as u32
            }),
            "GetLogicalProcessorInformation" => call!(2, k::GetLogicalProcessorInformation32, 0, 1),
            "GetLogicalProcessorInformationEx" => call!(3, k::GetLogicalProcessorInformationEx32, 0, 1, 2),
            "GetNumaProcessorNode" => call!(2, k::GetNumaProcessorNode32, 0, 1),
            "GetNumaProcessorNodeEx" => call!(2, k::GetNumaProcessorNodeEx32, 0, 1),
            "GetNumaNodeProcessorMask" => call!(2, k::GetNumaNodeProcessorMask32, 0, 1),
            "GetNumaNodeProcessorMaskEx" => call!(2, k::GetNumaNodeProcessorMaskEx32, 0, 1),
            "GetNumaAvailableMemoryNode" => call!(2, k::GetNumaAvailableMemoryNode, 0, 1),
            "GetNumaAvailableMemoryNodeEx" => call!(2, k::GetNumaAvailableMemoryNodeEx, 0, 1),
            "GetNumaHighestNodeNumber" => call!(1, k::GetNumaHighestNodeNumber, 0),
            "GetThreadGroupAffinity" => (2, unsafe {
                k::GetThreadGroupAffinity32(x86_handle(a[0]), a[1] as *mut u8) as u32
            }),
            "SetThreadGroupAffinity" => (3, unsafe {
                k::SetThreadGroupAffinity32(x86_handle(a[0]), a[1] as *const u8, a[2] as *mut u8) as u32
            }),
            "SetThreadAffinityMask" => (2, k::SetThreadAffinityMask32(x86_handle(a[0]), a[1])),
            "OpenThread" => call!(3, k::OpenThread, 0, 1, 2),
            "GetThreadId" => (1, k::GetThreadId(x86_handle(a[0]))),
            "GetProcessIdOfThread" => (1, k::GetProcessIdOfThread(x86_handle(a[0]))),
            "GetCurrentThread" => call!(0, k::GetCurrentThread),
            "GetCurrentThreadId" => call!(0, k::GetCurrentThreadId),
            "GetFileType" => call!(1, k::GetFileType, 0),
            "GetConsoleMode" => call!(2, k::GetConsoleMode, 0, 1),
            "SetConsoleMode" => call!(2, k::SetConsoleMode, 0, 1),
            "FlushConsoleInputBuffer" => call!(1, k::FlushConsoleInputBuffer, 0),
            "SetConsoleTextAttribute" => call!(2, k::SetConsoleTextAttribute, 0, 1),
            "SetConsoleCursorPosition" => call!(2, k::SetConsoleCursorPosition, 0, 1),
            "GetConsoleScreenBufferInfo" => call!(2, k::GetConsoleScreenBufferInfo, 0, 1),
            "ScrollConsoleScreenBufferW" => call!(5, k::ScrollConsoleScreenBufferW, 0, 1, 2, 3, 4),
            "GetConsoleCP" => call!(0, k::GetConsoleCP),
            "SetConsoleCP" => call!(1, k::SetConsoleCP, 0),
            "SetConsoleOutputCP" => call!(1, k::SetConsoleOutputCP, 0),
            "GetConsoleOutputCP" => call!(0, k::GetConsoleOutputCP),
            "SetStdHandle" => (2, k::SetStdHandle(a[0] as i32, x86_handle(a[1])) as u32),
            "SetConsoleTitleW" => call!(1, k::SetConsoleTitleW, 0),
            "GetConsoleTitleW" => call!(2, k::GetConsoleTitleW, 0, 1),
            "GetStringTypeExW" => call!(5, k::GetStringTypeExW, 0, 1, 2, 3, 4),
            "FoldStringA" => call!(5, k::FoldStringA, 0, 1, 2, 3, 4),
            "FoldStringW" => call!(5, k::FoldStringW, 0, 1, 2, 3, 4),
            "GetNumberFormatA" | "GetNumberFormatW" | "GetNumberFormatEx"
            | "GetCurrencyFormatA" | "GetCurrencyFormatW" | "GetCurrencyFormatEx" => (6, unsafe {
                k::number_format(a[0] as usize, import.name.ends_with("Ex"), a[1], a[2] as usize,
                    a[3] as *const u8, a[4] as *mut u8, a[5] as i32, !import.name.ends_with('A'), true, import.name.starts_with("GetCurrency"))
            } as u32),
            "GetUserGeoID" => call!(1, k::GetUserGeoID, 0),
            "GetUserDefaultGeoName" => call!(2, k::GetUserDefaultGeoName, 0, 1),
            "GetGeoInfoA" => call!(5, k::GetGeoInfoA, 0, 1, 2, 3, 4),
            "GetGeoInfoW" => call!(5, k::GetGeoInfoW, 0, 1, 2, 3, 4),
            "GetGeoInfoEx" => call!(4, k::GetGeoInfoEx, 0, 1, 2, 3),
            "GetCalendarInfoA" => call!(6, k::GetCalendarInfoA, 0, 1, 2, 3, 4, 5),
            "GetCalendarInfoW" => call!(6, k::GetCalendarInfoW, 0, 1, 2, 3, 4, 5),
            "GetCalendarInfoEx" => call!(7, k::GetCalendarInfoEx, 0, 1, 2, 3, 4, 5, 6),
            "GetSystemDefaultLocaleName" => call!(2, k::GetSystemDefaultLocaleName, 0, 1),
            "ResolveLocaleName" => call!(3, k::ResolveLocaleName, 0, 1, 2),
            "GetUserDefaultLocaleName" => call!(2, k::GetUserDefaultLocaleName, 0, 1),
            "IsValidLocaleName" => call!(1, k::IsValidLocaleName, 0),
            "LCIDToLocaleName" => call!(4, k::LCIDToLocaleName, 0, 1, 2, 3),
            "LocaleNameToLCID" => call!(2, k::LocaleNameToLCID, 0, 1),
            "GetLocaleInfoEx" => call!(4, k::GetLocaleInfoEx, 0, 1, 2, 3),
            "GetStringTypeA" => call!(5, k::GetStringTypeA, 0, 1, 2, 3, 4),
            "GetStringTypeW" => call!(4, k::GetStringTypeW, 0, 1, 2, 3),
            "GetSystemDefaultLangID" => call!(0, k::GetUserDefaultLangID),
            "AddVectoredContinueHandler" => call!(2, k::AddVectoredContinueHandler, 0, 1),
            "RemoveVectoredContinueHandler" => call!(1, k::RemoveVectoredContinueHandler, 0),
            "AddVectoredExceptionHandler" => call!(2, k::AddVectoredExceptionHandler, 0, 1),
            "RemoveVectoredExceptionHandler" => call!(1, k::RemoveVectoredExceptionHandler, 0),
            "SetUnhandledExceptionFilter" => call!(1, k::SetUnhandledExceptionFilter, 0),
            "SetThreadStackGuarantee" => call!(1, k::SetThreadStackGuarantee, 0),
            name @ ("GetEnvironmentStrings" | "GetEnvironmentStringsA" | "GetEnvironmentStringsW") => {
                let wide = name == "GetEnvironmentStringsW";
                let bytes = if wide {
                    f::guest_environment_block().into_iter().flat_map(u16::to_le_bytes).collect()
                } else {
                    f::guest_environment_block_oem()
                };
                let base = low_allocate(allocations, bytes.len());
                if base != 0 {
                    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), base as *mut u8, bytes.len()) };
                    allocations.lock().unwrap().blocks.get_mut(&base).unwrap().environment_snapshot_wide = Some(wide);
                } else {
                    mead_rt::set_guest_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
                }
                (0, base)
            }
            name @ ("FreeEnvironmentStringsA" | "FreeEnvironmentStringsW") => {
                let wide = name == "FreeEnvironmentStringsW";
                let mut allocations = allocations.lock().unwrap();
                let matches = allocations.get(&a[0]).is_some_and(|entry| entry.environment_snapshot_wide == Some(wide));
                if matches {
                    allocations.remove(&a[0]);
                } else {
                    mead_rt::set_guest_last_error(87);
                }
                (1, u32::from(matches))
            }
            "RegisterApplicationRestart" => call!(2, k::RegisterApplicationRestart, 0, 1),
            "UnregisterApplicationRestart" => call!(0, k::UnregisterApplicationRestart),
            "GetApplicationRestartSettings" => (4, unsafe {
                k::GetApplicationRestartSettings(
                    x86_handle(a[0]), a[1] as *mut u16, a[2] as *mut u32, a[3] as *mut u32,
                ) as u32
            }),
            "GetStdHandle" => call!(1, k::GetStdHandle, 0),
            "GetExitCodeThread" => call!(2, k::GetExitCodeThread, 0, 1),
            "GetThreadLocale" => call!(0, k::GetThreadLocale),
            "GetUserDefaultLCID" => call!(0, k::GetUserDefaultLCID),
            "ConvertDefaultLocale" => call!(1, k::ConvertDefaultLocale, 0),
            "SetThreadLocale" => call!(1, k::SetThreadLocale, 0),
            "IsValidLocale" => call!(2, k::IsValidLocale, 0, 1),
            "GetLocaleInfoA" => call!(4, k::GetLocaleInfoA, 0, 1, 2, 3),
            "GetLocaleInfoW" => call!(4, k::GetLocaleInfoW, 0, 1, 2, 3),
            "LCMapStringW" => call!(6, k::LCMapStringW, 0, 1, 2, 3, 4, 5),
            "GetDriveTypeW" => call!(1, f::GetDriveTypeW, 0),
            "GetDriveTypeA" => call!(1, f::GetDriveTypeA, 0),
            "GetLogicalDriveStringsA" => call!(2, f::GetLogicalDriveStringsA, 0, 1),
            "GetLogicalDriveStringsW" => call!(2, f::GetLogicalDriveStringsW, 0, 1),
            "GetVolumeInformationW" => call!(8, f::GetVolumeInformationW, 0, 1, 2, 3, 4, 5, 6, 7),
            "GetVolumeInformationA" => call!(8, f::GetVolumeInformationA, 0, 1, 2, 3, 4, 5, 6, 7),
            "GetVolumeInformationByHandleW" => call!(8, f::GetVolumeInformationByHandleW, 0, 1, 2, 3, 4, 5, 6, 7),
            "SetEndOfFile" => call!(1, f::SetEndOfFile, 0),
            "CreateSemaphoreA" => call!(4, mead_winapi::sync::CreateSemaphoreA, 0, 1, 2, 3),
            "CreateSemaphoreW" => call!(4, mead_winapi::sync::CreateSemaphoreW, 0, 1, 2, 3),
            "CreateSemaphoreExA" => call!(6, mead_winapi::sync::CreateSemaphoreExA, 0, 1, 2, 3, 4, 5),
            "CreateSemaphoreExW" => call!(6, mead_winapi::sync::CreateSemaphoreExW, 0, 1, 2, 3, 4, 5),
            "OpenSemaphoreA" => call!(3, mead_winapi::sync::OpenSemaphoreA, 0, 1, 2),
            "OpenSemaphoreW" => call!(3, mead_winapi::sync::OpenSemaphoreW, 0, 1, 2),
            "ReleaseSemaphore" => call!(3, mead_winapi::sync::ReleaseSemaphore, 0, 1, 2),
            "CreateEventA" => call!(4, mead_winapi::sync::CreateEventA, 0, 1, 2, 3),
            "CreateEventExA" => call!(4, mead_winapi::sync::CreateEventExA, 0, 1, 2, 3),
            "CreateEventExW" => call!(4, mead_winapi::sync::CreateEventExW, 0, 1, 2, 3),
            "OpenEventA" => call!(3, mead_winapi::sync::OpenEventA, 0, 1, 2),
            "OpenEventW" => call!(3, mead_winapi::sync::OpenEventW, 0, 1, 2),
            "CreateEventW" => call!(4, mead_winapi::sync::CreateEventW, 0, 1, 2, 3),
            "SetEvent" => call!(1, mead_winapi::sync::SetEvent, 0),
            "ResetEvent" => call!(1, mead_winapi::sync::ResetEvent, 0),
            "WaitForMultipleObjects" => {
                if a[0] == 0 || a[0] > 64 || a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, u32::MAX));
                }
                let handles: Vec<_> = (0..a[0])
                    .map(|i| unsafe { x86_handle((a[1] as *const u32).add(i as usize).read_unaligned()) })
                    .collect();
                (4, unsafe { mead_winapi::sync::WaitForMultipleObjects(
                    a[0], handles.as_ptr(), a[2] as i32, a[3],
                ) })
            }
            "WaitForSingleObject" => call!(2, mead_winapi::sync::WaitForSingleObject, 0, 1),
            "VerifyVersionInfoW" => (4, unsafe {
                k::VerifyVersionInfoW(
                    a[0] as *const u8,
                    a[1],
                    u64::from(a[2]) | (u64::from(a[3]) << 32),
                )
            } as u32),
            "DuplicateHandle" => {
                let mut handle = 0usize;
                let ok = unsafe {
                    k::DuplicateHandle(x86_handle(a[0]), x86_handle(a[1]), x86_handle(a[2]),
                        if a[3] == 0 { ptr::null_mut() } else { &mut handle },
                        a[4], a[5] as i32, a[6])
                };
                if ok != 0 && a[3] != 0 {
                    unsafe { (a[3] as *mut u32).write_unaligned(handle as u32) };
                }
                (7, ok as u32)
            }
            "SetThreadExecutionState" => call!(1, k::SetThreadExecutionState, 0),
            "OpenProcess" => call!(3, k::OpenProcess, 0, 1, 2),
            "GetProcessId" => (1, k::GetProcessId(x86_handle(a[0]))),
            "ProcessIdToSessionId" => call!(2, k::ProcessIdToSessionId, 0, 1),
            "TerminateProcess" if a[0] == u32::MAX => call!(2, k::TerminateProcess, 0, 1),
            "TerminateProcess" => {
                mead_rt::set_guest_last_error(6);
                (2, 0)
            }
            "GetExitCodeProcess" => call!(2, k::GetExitCodeProcess, 0, 1),
            "CreateProcessW" => {
                let mut startup = [0u64; 13];
                let startup_ptr = if a[8] == 0 {
                    ptr::null()
                } else {
                    let guest = a[8] as *const u32;
                    if unsafe { guest.read_unaligned() } < 68 {
                        mead_rt::set_guest_last_error(87);
                        return Some((10, 0));
                    }
                    startup[0] = 104;
                    startup[2] = unsafe { guest.add(2).read_unaligned() } as u64;
                    startup.as_ptr().cast()
                };
                let mut info = [0u64; 3];
                let result = unsafe {
                    k::CreateProcessW(
                        a[0] as *const u16,
                        a[1] as *mut u16,
                        ptr::null(),
                        ptr::null(),
                        a[4] as i32,
                        a[5],
                        a[6] as *const u8,
                        a[7] as *const u16,
                        startup_ptr,
                        info.as_mut_ptr().cast(),
                    )
                };
                if result != 0 && a[9] != 0 {
                    let fields = [
                        info[0] as u32,
                        info[1] as u32,
                        info[2] as u32,
                        (info[2] >> 32) as u32,
                    ];
                    unsafe { (a[9] as *mut [u32; 4]).write_unaligned(fields) };
                }
                (10, result as u32)
            }
            "GetSystemWindowsDirectoryW" => call!(2, k::GetWindowsDirectoryW, 0, 1),
            "SetFilePointerEx" => (5, unsafe {
                f::SetFilePointerEx(
                    a[0] as usize,
                    (u64::from(a[1]) | (u64::from(a[2]) << 32)) as i64,
                    a[3] as *mut i64,
                    a[4],
                )
            } as u32),
            "GetSystemTime" => {
                unsafe { k::GetSystemTime(a[0] as *mut u16) };
                (1, 0)
            }
            "GetSystemTimePreciseAsFileTime" => {
                unsafe { k::GetSystemTimePreciseAsFileTime(a[0] as *mut u64) };
                (1, 0)
            }
            "DosDateTimeToFileTime" => call!(3, k::DosDateTimeToFileTime, 0, 1, 2),
            "FileTimeToDosDateTime" => call!(3, k::FileTimeToDosDateTime, 0, 1, 2),
            "SystemTimeToFileTime" => call!(2, k::SystemTimeToFileTime, 0, 1),
            "SystemTimeToTzSpecificLocalTimeEx" => call!(3, k::SystemTimeToTzSpecificLocalTimeEx, 0, 1, 2),
            "TzSpecificLocalTimeToSystemTimeEx" => call!(3, k::TzSpecificLocalTimeToSystemTimeEx, 0, 1, 2),
            "TzSpecificLocalTimeToSystemTime" => call!(3, k::TzSpecificLocalTimeToSystemTime, 0, 1, 2),
            "SystemTimeToTzSpecificLocalTime" => call!(3, k::SystemTimeToTzSpecificLocalTime, 0, 1, 2),
            "GetVolumePathNameW" => call!(3, f::GetVolumePathNameW, 0, 1, 2),
            "GetVolumePathNameA" => call!(3, f::GetVolumePathNameA, 0, 1, 2),
            "PeekConsoleInputA" => call!(4, k::PeekConsoleInputA, 0, 1, 2, 3),
            "PeekConsoleInputW" => call!(4, k::PeekConsoleInputW, 0, 1, 2, 3),
            "GetNumberOfConsoleInputEvents" => call!(2, k::GetNumberOfConsoleInputEvents, 0, 1),
            "WriteConsoleInputA" => call!(4, k::WriteConsoleInputA, 0, 1, 2, 3),
            "WriteConsoleInputW" => call!(4, k::WriteConsoleInputW, 0, 1, 2, 3),
            "ReadConsoleInputA" => call!(4, k::ReadConsoleInputA, 0, 1, 2, 3),
            "ReadConsoleInputW" => call!(4, k::ReadConsoleInputW, 0, 1, 2, 3),
            "ReadConsoleA" => call!(5, k::ReadConsoleA, 0, 1, 2, 3, 4),
            "ReadConsoleW" => call!(5, k::ReadConsoleW, 0, 1, 2, 3, 4),
            "WriteConsoleA" => call!(5, k::WriteConsoleA, 0, 1, 2, 3, 4),
            "WriteConsoleW" => call!(5, k::WriteConsoleW, 0, 1, 2, 3, 4),
            "SetSystemTime" => call!(1, k::SetSystemTime, 0),
            "SetLocalTime" => call!(1, k::SetLocalTime, 0),
            "GetLocalTime" => {
                unsafe { k::GetLocalTime(a[0] as *mut u16) };
                (1, 0)
            }
            "SetErrorMode" => call!(1, k::SetErrorMode, 0),
            "GetErrorMode" => call!(0, k::GetErrorMode),
            "GetThreadErrorMode" => call!(0, k::GetThreadErrorMode),
            "SetThreadErrorMode" => call!(2, k::SetThreadErrorMode, 0, 1),
            "GetProductInfo" => call!(5, k::GetProductInfo, 0, 1, 2, 3, 4),
            "GetVersionExW" => call!(1, k::GetVersionExW, 0),
            "QueryInterruptTime" => {
                unsafe { k::QueryInterruptTime(a[0] as *mut u64) };
                (1, 0)
            }
            "QueryInterruptTimePrecise" => {
                unsafe { k::QueryInterruptTimePrecise(a[0] as *mut u64) };
                (1, 0)
            }
            "QueryUnbiasedInterruptTime" => call!(1, k::QueryUnbiasedInterruptTime, 0),
            "QueryUnbiasedInterruptTimePrecise" => {
                unsafe { k::QueryUnbiasedInterruptTimePrecise(a[0] as *mut u64) };
                (1, 0)
            }
            "GetTickCount" => call!(0, k::GetTickCount),
            "GetLastError" => call!(0, k::GetLastError),
            "GetCurrentProcess" => (0, u32::MAX),
            "GetCommandLineW" => (0, command_line[0]),
            "GetCommandLineA" => (0, command_line[1]),
            "GetModuleHandleExW" => {
                const FROM_ADDRESS: u32 = 4;
                if a[2] == 0 || a[0] & !7 != 0 || a[0] & 3 == 3 {
                    mead_rt::set_guest_last_error(87);
                    return Some((3, 0));
                }
                let module = if a[0] & FROM_ADDRESS != 0 {
                    match a[1].checked_sub(image) {
                        Some(offset) if u64::from(offset) < mead_rt::guest_image_size() => image,
                        _ => 0,
                    }
                } else if a[1] == 0 {
                    image
                } else {
                    let name = unsafe { mead_rt::wide_to_string(a[1] as *const u16) }
                        .unwrap_or_default();
                    let main = mead_rt::guest_args().first().cloned().unwrap_or_default();
                    let filename = main.rsplit(['/', '\\']).next().unwrap_or_default();
                    if name.eq_ignore_ascii_case(&main) || name.eq_ignore_ascii_case(filename) {
                        image
                    } else {
                        module_token(&name)
                    }
                };
                unsafe { (a[2] as *mut u32).write_unaligned(module) };
                if module == 0 {
                    mead_rt::set_guest_last_error(126);
                }
                (3, u32::from(module != 0))
            }
            "GetModuleFileNameA" => {
                if a[0] != 0 && a[0] != image {
                    mead_rt::set_guest_last_error(126);
                    (3, 0)
                } else if a[1] == 0 || a[2] == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    (3, unsafe { k::GetModuleFileNameA(0, a[1] as *mut u8, a[2]) })
                }
            }
            "K32GetModuleFileNameExW" => (4, unsafe {
                k::K32GetModuleFileNameExW(x86_handle(a[0]), a[1] as usize, a[2] as *mut u16, a[3])
            }),
            "GetModuleFileNameW" if matches!(a[0], 0) || a[0] == image => (3, unsafe {
                k::GetModuleFileNameW(0, a[1] as *mut u16, a[2])
            }),
            "FreeLibrary"
                if a[0]
                    .checked_sub(MODULE_TOKEN)
                    .is_some_and(|i| (i as usize) < MODULES.len()) =>
            {
                (1, 1)
            }
            "FreeLibrary" => {
                mead_rt::set_guest_last_error(126);
                (1, 0)
            }
            "GetUserDefaultUILanguage" => call!(0, k::GetUserDefaultUILanguage),
            "IsWow64Process2" => {
                let pid = k::GetProcessId(a[0] as i32 as isize as usize);
                if pid == 0 {
                    (3, 0)
                } else if a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    (3, 0)
                } else {
                    unsafe {
                        (a[1] as *mut u16).write_unaligned(0x014c); // IMAGE_FILE_MACHINE_I386
                        if a[2] != 0 {
                            (a[2] as *mut u16).write_unaligned(0x8664); // IMAGE_FILE_MACHINE_AMD64
                        }
                    }
                    (3, 1)
                }
            }
            "GetSystemWow64DirectoryA" => {
                let path = b"C:\\Windows\\SysWOW64\0";
                if a[1] < path.len() as u32 {
                    (2, path.len() as u32)
                } else if a[0] != 0 {
                    unsafe { ptr::copy_nonoverlapping(path.as_ptr(), a[0] as *mut u8, path.len()) };
                    (2, path.len() as u32 - 1)
                } else {
                    (2, 0)
                }
            }
            "GetSystemWow64DirectoryW" => {
                let path: Vec<_> = r"C:\Windows\SysWOW64".encode_utf16().chain([0]).collect();
                let size = path.len() as u32;
                if a[1] < size {
                    (2, size)
                } else if a[0] != 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(path.as_ptr(), a[0] as *mut u16, path.len())
                    };
                    (2, size - 1)
                } else {
                    (2, 0)
                }
            }
            "Wow64DisableWow64FsRedirection" if a[0] != 0 => {
                // Mead has no host filesystem redirection to undo.
                unsafe { (a[0] as *mut u32).write_unaligned(0) };
                (1, 1)
            }
            "Wow64RevertWow64FsRedirection" if a[0] == 0 => (1, 1),
            "Wow64EnableWow64FsRedirection" => (1, 1),
            "IsWow64Process" if a[0] == u32::MAX && a[1] != 0 => {
                unsafe { (a[1] as *mut u32).write_unaligned(1) };
                (2, 1)
            }
            "GetWindowsDirectoryW" => call!(2, k::GetWindowsDirectoryW, 0, 1),
            "GetSystemDirectoryW" => call!(2, f::GetSystemDirectoryW, 0, 1),
            "GetTempFileNameW" => (4, unsafe {
                temp_file_name(
                    a[0] as *const u16,
                    a[1] as *const u16,
                    a[2],
                    a[3] as *mut u16,
                )
            }),
            "WritePrivateProfileStringW" => (4, unsafe { profile::write(a) }),
            "GetPrivateProfileStringW" => (6, unsafe { profile::get(a) }),
            "GetTempPathW" => call!(2, k::GetTempPathW, 0, 1),
            "GetFileAttributesW" => call!(1, f::GetFileAttributesW, 0),
            "GetFileInformationByHandle" => call!(2, f::GetFileInformationByHandle, 0, 1),
            "GetFileInformationByHandleEx" => call!(4, f::GetFileInformationByHandleEx, 0, 1, 2, 3),
            "SetFileInformationByHandle" => (4, unsafe {
                f::set_file_information32(x86_handle(a[0]), a[1], a[2] as *const u8, a[3])
            } as u32),
            "CreateDirectoryW" => call!(2, k::CreateDirectoryW, 0, 1),
            "CopyFileA" => call!(3, f::CopyFileA, 0, 1, 2),
            "CopyFileW" => call!(3, f::CopyFileW, 0, 1, 2),
            "CreateHardLinkW" => call!(3, f::CreateHardLinkW, 0, 1, 2),
            "DeleteFileW" => call!(1, f::DeleteFileW, 0),
            "SetCurrentDirectoryW" => call!(1, f::SetCurrentDirectoryW, 0),
            "CreateToolhelp32Snapshot" => call!(2, k::toolhelp::CreateToolhelp32Snapshot, 0, 1),
            name @ ("Process32First" | "Process32Next" | "Process32FirstW" | "Process32NextW") => (
                2, unsafe {
                    k::toolhelp::process_entry32(
                        a[0] as usize, a[1] as *mut u8, name.starts_with("Process32First"), name.ends_with('W'),
                    )
                } as u32,
            ),
            "CloseHandle" if a[0] == security::PROCESS_TOKEN => (1, 1),
            "CloseHandle" => call!(1, f::CloseHandle, 0),
            "lstrcpyW" => call!(2, k::lstrcpyW, 0, 1),
            "lstrcpynW" => call!(3, k::lstrcpynW, 0, 1, 2),
            "lstrcatW" => call!(2, k::lstrcatW, 0, 1),
            "CompareFileTime" => call!(2, k::CompareFileTime, 0, 1),
            "MulDiv" => call!(3, k::MulDiv, 0, 1, 2),
            "ExpandEnvironmentStringsA" => call!(3, k::ExpandEnvironmentStringsA, 0, 1, 2),
            "SetDllDirectoryA" => call!(1, k::SetDllDirectoryA, 0),
            "ExpandEnvironmentStringsW" => call!(3, k::ExpandEnvironmentStringsW, 0, 1, 2),
            "MoveFileExW" => call!(3, f::MoveFileExW, 0, 1, 2),
            "MoveFileA" => call!(2, f::MoveFileA, 0, 1),
            "MoveFileW" => call!(2, f::MoveFileW, 0, 1),
            "GetFileTime" => call!(4, f::GetFileTime, 0, 1, 2, 3),
            "SetFileTime" => call!(4, f::SetFileTime, 0, 1, 2, 3),
            "MultiByteToWideChar" => call!(6, k::MultiByteToWideChar, 0, 1, 2, 3, 4, 5),
            "WideCharToMultiByte" => call!(8, k::WideCharToMultiByte, 0, 1, 2, 3, 4, 5, 6, 7),
            "lstrlenW" => call!(1, k::lstrlenW, 0),
            "lstrlenA" => (
                1,
                if a[0] == 0 {
                    0
                } else {
                    unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) }
                        .to_bytes()
                        .len() as u32
                },
            ),
            "SetFileAttributesA" => call!(2, f::SetFileAttributesA, 0, 1),
            "SetFileAttributesW" => call!(2, f::SetFileAttributesW, 0, 1),
            "RemoveDirectoryW" => call!(1, f::RemoveDirectoryW, 0),
            "SetEnvironmentVariableW" => call!(2, f::SetEnvironmentVariableW, 0, 1),
            "CreatePipe" => {
                if a[0] == 0 || a[1] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, 0));
                }
                let inherit = a[2] != 0
                    && unsafe { (a[2] as *const u32).add(2).read_unaligned() } != 0;
                match f::anonymous_pipe::create(inherit) {
                    Ok((reader, writer)) => {
                        unsafe {
                            (a[0] as *mut u32).write_unaligned(reader as u32);
                            (a[1] as *mut u32).write_unaligned(writer as u32);
                        }
                        (4, 1)
                    }
                    Err(error) => {
                        mead_rt::set_guest_last_error(error);
                        (4, 0)
                    }
                }
            }
            "SetHandleInformation" => (3, f::SetHandleInformation(a[0] as usize, a[1], a[2]) as u32),
            "CreateNamedPipeW" => {
                let path = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default();
                (8, f::named_pipe::create_with_timeout(&path, a[1], a[2], a[3], a[6]) as u32)
            }
            "ConnectNamedPipe" => (2, f::named_pipe::connect(a[0] as usize, a[1] as usize) as u32),
            "SetNamedPipeHandleState" => (4, unsafe {
                f::named_pipe::SetNamedPipeHandleState(
                    a[0] as usize, a[1] as *const u32, a[2] as *const u32, a[3] as *const u32,
                )
            } as u32),
            "CreateFileA" | "CreateFileW" => {
                let inherit = if a[3] == 0 {
                    false
                } else {
                    let attributes = unsafe { (a[3] as *const [u32; 3]).read_unaligned() };
                    if attributes[0] != 12 {
                        mead_rt::set_guest_last_error(87);
                        return Some((7, u32::MAX));
                    }
                    attributes[2] != 0
                };
                let handle = unsafe {
                    if import.name == "CreateFileW" {
                        f::CreateFileW(a[0] as *const u16, a[1], a[2], ptr::null(), a[4], a[5], x86_handle(a[6]))
                    } else {
                        f::CreateFileA(a[0] as *const u8, a[1], a[2], ptr::null(), a[4], a[5], x86_handle(a[6]))
                    }
                };
                if inherit && handle != usize::MAX {
                    f::mark_inherited_file(handle);
                }
                (7, handle as u32)
            }
            "ReadFile" if a[4] == 0 => call!(5, f::ReadFile, 0, 1, 2, 3, 4),
            "WriteFile" if a[4] == 0 => call!(5, f::WriteFile, 0, 1, 2, 3, 4),
            "GlobalReAlloc" | "LocalReAlloc" => {
                let (pointer, bytes, flags) = (a[0], a[1], a[2]);
                let resized = if flags & !0x42 != 0 || bytes == 0 {
                    mead_rt::set_guest_last_error(87);
                    0
                } else if !allocations.lock().unwrap().contains_key(&pointer) {
                    mead_rt::set_guest_last_error(6);
                    0
                } else {
                    let heap_flags = (if flags & 2 == 0 { 0x10 } else { 0 })
                        | (if flags & 0x40 != 0 { 8 } else { 0 });
                    let resized = low_reallocate(allocations, pointer, bytes as usize, heap_flags);
                    if resized == 0 {
                        mead_rt::set_guest_last_error(8);
                    }
                    resized
                };
                (3, resized)
            }
            "GlobalHandle" | "GlobalFlags" => {
                let flags = import.name == "GlobalFlags";
                if allocations.lock().unwrap().contains_key(&a[0]) {
                    (1, if flags { 0 } else { a[0] })
                } else {
                    mead_rt::set_guest_last_error(6);
                    (1, if flags { 0x8000 } else { 0 })
                }
            }
            "GlobalSize" | "LocalSize" => {
                let allocations = allocations.lock().unwrap();
                if let Some(allocation) = allocations.get(&a[0]) {
                    (1, allocation.requested as u32)
                } else {
                    if import.name == "LocalSize" {
                        mead_rt::set_guest_last_error(6);
                    }
                    (1, 0)
                }
            }
            "GlobalLock" | "LocalLock" => (
                1,
                if allocations.lock().unwrap().contains_key(&a[0]) {
                    a[0]
                } else {
                    if import.name == "LocalLock" {
                        mead_rt::set_guest_last_error(6);
                    }
                    0
                },
            ),
            "GlobalUnlock" => (
                1,
                k::unlock_fixed_global_memory(allocations.lock().unwrap().contains_key(&a[0])) as u32,
            ),
            "LocalUnlock" => {
                let error = if allocations.lock().unwrap().contains_key(&a[0]) { 158 } else { 6 };
                mead_rt::set_guest_last_error(error);
                (1, 0)
            }
            "GlobalFree" => (
                1,
                if a[0] == 0 || allocations.lock().unwrap().remove(&a[0]).is_some() {
                    0
                } else {
                    a[0]
                },
            ),
            "GenerateConsoleCtrlEvent" => (2, k::GenerateConsoleCtrlEvent(a[0], a[1]) as u32),
            "QueueUserAPC" => (3, k::linux_apc::QueueUserAPC(a[0] as usize, x86_handle(a[1]), a[2] as usize)),
            "Sleep" => {
                mead_winapi::synonyms::Sleep(a[0]);
                (1, 0)
            }
            "GetLongPathNameW" => call!(3, f::GetLongPathNameW, 0, 1, 2),
            "GetFullPathNameW" => {
                let mut part = ptr::null_mut();
                let result = unsafe {
                    k::GetFullPathNameW(a[0] as *const u16, a[1], a[2] as *mut u16, &mut part)
                };
                if a[3] != 0 && result != 0 && result < a[1] {
                    unsafe { (a[3] as *mut u32).write_unaligned(part as usize as u32) };
                }
                (4, result)
            }
            "GetFileSize" => call!(2, f::GetFileSize, 0, 1),
            "SetFilePointer" => call!(4, f::SetFilePointer, 0, 1, 2, 3),
            "GetDiskFreeSpaceW" => call!(5, f::GetDiskFreeSpaceW, 0, 1, 2, 3, 4),
            "GetDiskFreeSpaceA" => call!(5, f::GetDiskFreeSpaceA, 0, 1, 2, 3, 4),
            "GetDiskFreeSpaceExA" => call!(4, f::GetDiskFreeSpaceExA, 0, 1, 2, 3),
            "GetDiskFreeSpaceExW" => call!(4, f::GetDiskFreeSpaceExW, 0, 1, 2, 3),
            "FindFirstFileA" => call!(2, f::FindFirstFileA, 0, 1),
            "FindFirstFileW" => call!(2, f::FindFirstFileW, 0, 1),
            "FindFirstFileExA" => call!(6, f::FindFirstFileExA, 0, 1, 2, 3, 4, 5),
            "FindFirstFileExW" => call!(6, f::FindFirstFileExW, 0, 1, 2, 3, 4, 5),
            "FindNextFileA" => call!(2, f::FindNextFileA, 0, 1),
            "FindNextFileW" => call!(2, f::FindNextFileW, 0, 1),
            "FindFirstStreamW" => call!(4, f::FindFirstStreamW, 0, 1, 2, 3),
            "FindNextStreamW" => call!(2, f::FindNextStreamW, 0, 1),
            "FindClose" => call!(1, f::FindClose, 0),
            "lstrcmpW" => call!(2, k::lstrcmpW, 0, 1),
            "lstrcmpiW" => call!(2, k::lstrcmpiW, 0, 1),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("gdiplus.dll") {
        return unsafe { gdiplus::dispatch(&import.name, a, allocations) };
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") {
        match import.name.as_str() {
            "RtlAddVectoredExceptionHandler" => return Some(call!(2, k::AddVectoredExceptionHandler, 0, 1)),
            "RtlRemoveVectoredExceptionHandler" => return Some(call!(1, k::RemoveVectoredExceptionHandler, 0)),
            "RtlAddVectoredContinueHandler" => return Some(call!(2, k::AddVectoredContinueHandler, 0, 1)),
            "RtlRemoveVectoredContinueHandler" => return Some(call!(1, k::RemoveVectoredContinueHandler, 0)),
            _ => {}
        }
    }
    if is_etw_provider_dll(dll) {
        use mead_winapi::advapi32 as api;
        let handle = || u64::from(a[0]) | (u64::from(a[1]) << 32);
        match import.name.as_str() {
            "EventActivityIdControl" | "EtwEventActivityIdControl" =>
                return Some(call!(2, api::EventActivityIdControl, 0, 1)),
            "EventWriteEx" | "EtwEventWriteEx" => return Some((10, unsafe {
                api::EventWriteEx(handle(), a[2] as *const u8,
                    u64::from(a[3]) | (u64::from(a[4]) << 32), a[5],
                    a[6] as *const u8, a[7] as *const u8, a[8], a[9] as *const u8)
            })),
            "EventWriteString" | "EtwEventWriteString" => return Some((6, unsafe {
                api::EventWriteString(handle(), a[2] as u8, u64::from(a[3]) | (u64::from(a[4]) << 32), a[5] as *const u16)
            })),
            "EventRegister" | "EtwEventRegister" => return Some((4, unsafe { api::register_etw_provider(a[0] as *const u8, a[3] as *mut u64, None) })),
            "EventUnregister" | "EtwEventUnregister" => return Some((2, api::EventUnregister(handle()))),
            "EventSetInformation" | "EtwEventSetInformation" => return Some((5, unsafe {
                api::EventSetInformation(handle(), a[2], a[3] as *const u8, a[4])
            })),
            "EventWriteTransfer" | "EtwEventWriteTransfer" => return Some((7, unsafe {
                api::EventWriteTransfer(handle(), a[2] as *const u8, a[3] as *const u8, a[4] as *const u8, a[5], a[6] as *const u8)
            })),
            "EventWrite" | "EtwEventWrite" => return Some((5, unsafe {
                api::EventWrite(handle(), a[2] as *const u8, a[3], a[4] as *const u8)
            })),
            "EventEnabled" | "EtwEventEnabled" => return Some((3, u32::from(api::EventEnabled(handle(), a[2] as *const u8)))),
            "EventProviderEnabled" | "EtwEventProviderEnabled" => return Some((5, u32::from(
                api::EventProviderEnabled(handle(), a[2] as u8, u64::from(a[3]) | (u64::from(a[4]) << 32))
            ))),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("ntdll.dll") {
        use mead_winapi::ntdll;
        return Some(match import.name.as_str() {
            "RtlGetThreadErrorMode" => call!(0, ntdll::RtlGetThreadErrorMode),
            "RtlSetThreadErrorMode" => call!(2, ntdll::RtlSetThreadErrorMode, 0, 1),
            "RtlIsCurrentProcess" => (1, u32::from(k::RtlIsCurrentProcess(x86_handle(a[0])))),
            "RtlIsCurrentThread" => (1, u32::from(k::RtlIsCurrentThread(x86_handle(a[0])))),
            "RtlIsProcessorFeaturePresent" => call!(1, k::RtlIsProcessorFeaturePresent, 0),
            "RtlGetCurrentProcessorNumberEx" => {
                unsafe { k::GetCurrentProcessorNumberEx32(a[0] as *mut u8) };
                (1, 0)
            }
            "RtlGetNtProductType" => call!(1, ntdll::RtlGetNtProductType, 0),
            "RtlGetProductInfo" => call!(5, ntdll::RtlGetProductInfo, 0, 1, 2, 3, 4),
            "RtlGetVersion" => call!(1, ntdll::RtlGetVersion, 0),
            "NtCreateSemaphore" | "ZwCreateSemaphore" | "NtOpenSemaphore" | "ZwOpenSemaphore" => {
                let create = import.name.ends_with("CreateSemaphore");
                let argc = if create { 5 } else { 3 };
                if a[0] == 0 {
                    return Some((argc, 0xc000_0005));
                }
                let initial = create.then(|| (a[3] as i32, a[4] as i32));
                match unsafe { ntdll::semaphore_handle(a[1], a[2] as *const u8, initial, true) } {
                    Ok((handle, status)) => {
                        unsafe { (a[0] as *mut u32).write_unaligned(handle as u32) };
                        (argc, status as u32)
                    }
                    Err(status) => (argc, status as u32),
                }
            }
            "NtQuerySemaphore" | "ZwQuerySemaphore" => (5, unsafe {
                ntdll::NtQuerySemaphore(
                    x86_handle(a[0]), a[1], a[2] as *mut i32, a[3], a[4] as *mut u32,
                ) as u32
            }),
            "NtCreateMutant" | "ZwCreateMutant" | "NtOpenMutant" | "ZwOpenMutant" => {
                let create = import.name.ends_with("CreateMutant");
                let argc = if create { 4 } else { 3 };
                if a[0] == 0 {
                    return Some((argc, 0xc000_0005));
                }
                let initial = create.then(|| a[3] as u8 != 0);
                match unsafe { ntdll::mutant_handle(a[1], a[2] as *const u8, initial, true) } {
                    Ok((handle, status)) => {
                        unsafe { (a[0] as *mut u32).write_unaligned(handle as u32) };
                        (argc, status as u32)
                    }
                    Err(status) => (argc, status as u32),
                }
            }
            "NtReleaseMutant" | "ZwReleaseMutant" => (2, unsafe {
                ntdll::NtReleaseMutant(x86_handle(a[0]), a[1] as *mut i32) as u32
            }),
            "NtReleaseSemaphore" | "ZwReleaseSemaphore" => (3, unsafe {
                ntdll::NtReleaseSemaphore(x86_handle(a[0]), a[1] as i32, a[2] as *mut i32) as u32
            }),
            "NtCreateEvent" | "ZwCreateEvent" | "NtOpenEvent" | "ZwOpenEvent" => {
                let create = import.name.ends_with("CreateEvent");
                let argc = if create { 5 } else { 3 };
                if a[0] == 0 {
                    return Some((argc, 0xc000_0005));
                }
                let initial = create.then(|| (a[3], a[4] as u8 != 0));
                match unsafe { ntdll::event_handle(a[1], a[2] as *const u8, initial, true) } {
                    Ok((handle, status)) => {
                        unsafe { (a[0] as *mut u32).write_unaligned(handle as u32) };
                        (argc, status as u32)
                    }
                    Err(status) => (argc, status as u32),
                }
            }
            "NtQueryEvent" | "ZwQueryEvent" => (5, unsafe {
                ntdll::NtQueryEvent(x86_handle(a[0]), a[1], a[2] as *mut i32, a[3], a[4] as *mut u32) as u32
            }),
            "NtSetEventBoostPriority" | "ZwSetEventBoostPriority" => {
                (1, ntdll::NtSetEventBoostPriority(x86_handle(a[0])) as u32)
            }
            "NtSetEvent" | "ZwSetEvent" => (2, unsafe {
                ntdll::NtSetEvent(x86_handle(a[0]), a[1] as *mut i32) as u32
            }),
            "NtResetEvent" | "ZwResetEvent" => (2, unsafe {
                ntdll::NtResetEvent(x86_handle(a[0]), a[1] as *mut i32) as u32
            }),
            "NtClearEvent" | "ZwClearEvent" => (1, ntdll::NtClearEvent(x86_handle(a[0])) as u32),
            "RtlMoveMemory" => {
                unsafe { ntdll::RtlMoveMemory(a[0] as *mut u8, a[1] as *const u8, a[2] as usize) };
                (3, 0)
            }
            "RtlFillMemory" => {
                unsafe { ntdll::RtlFillMemory(a[0] as *mut u8, a[1] as usize, a[2] as u8) };
                (3, 0)
            }
            "RtlZeroMemory" => {
                unsafe { ntdll::RtlZeroMemory(a[0] as *mut u8, a[1] as usize) };
                (2, 0)
            }
            "RtlInitializeBitMap" => {
                unsafe { (a[0] as *mut [u32; 2]).write_unaligned([a[2], a[1]]) };
                (3, 0)
            }
            "RtlFindClearBits" | "RtlFindSetBits" | "RtlFindClearBitsAndSet" | "RtlFindSetBitsAndClear" => {
                use ntdll::bitmap::*;
                if a[0] == 0 {
                    return Some((3, u32::MAX));
                }
                let [size, buffer] = unsafe { (a[0] as *const [u32; 2]).read_unaligned() };
                let header = Bitmap { size, buffer: buffer as *mut u32 };
                let search = match import.name.as_str() {
                    "RtlFindClearBits" => RtlFindClearBits,
                    "RtlFindSetBits" => RtlFindSetBits,
                    "RtlFindClearBitsAndSet" => RtlFindClearBitsAndSet,
                    _ => RtlFindSetBitsAndClear,
                };
                (3, unsafe { search(&header, a[1], a[2]) })
            }
            "RtlFindNextForwardRunClear" | "RtlFindNextForwardRunSet"
            | "RtlFindLongestRunClear" | "RtlFindLongestRunSet"
            | "RtlFindLastBackwardRunClear" | "RtlFindLastBackwardRunSet"
            | "RtlFindClearRuns" | "RtlFindSetRuns" => {
                use ntdll::bitmap::*;
                let [size, buffer] = if a[0] == 0 {
                    [0, 0]
                } else {
                    unsafe { (a[0] as *const [u32; 2]).read_unaligned() }
                };
                let header = Bitmap { size, buffer: buffer as *mut u32 };
                unsafe {
                    match import.name.as_str() {
                        "RtlFindNextForwardRunClear" => (3, RtlFindNextForwardRunClear(&header, a[1], a[2] as *mut u32)),
                        "RtlFindNextForwardRunSet" => (3, RtlFindNextForwardRunSet(&header, a[1], a[2] as *mut u32)),
                        "RtlFindLongestRunClear" => (2, RtlFindLongestRunClear(&header, a[1] as *mut u32)),
                        "RtlFindLastBackwardRunClear" => (3, RtlFindLastBackwardRunClear(&header, a[1], a[2] as *mut u32)),
                        "RtlFindLastBackwardRunSet" => (3, RtlFindLastBackwardRunSet(&header, a[1], a[2] as *mut u32)),
                        "RtlFindClearRuns" => (4, RtlFindClearRuns(&header, a[1] as *mut [u32; 2], a[2], a[3] as u8)),
                        "RtlFindSetRuns" => (4, RtlFindSetRuns(&header, a[1] as *mut [u32; 2], a[2], a[3] as u8)),
                        _ => (2, RtlFindLongestRunSet(&header, a[1] as *mut u32)),
                    }
                }
            }
            "RtlSetBits" | "RtlClearBits" | "RtlAreBitsSet" | "RtlAreBitsClear"
            | "RtlSetAllBits" | "RtlClearAllBits" | "RtlNumberOfSetBits" | "RtlNumberOfClearBits" => {
                use ntdll::bitmap::*;
                let [size, buffer] = unsafe { (a[0] as *const [u32; 2]).read_unaligned() };
                let header = Bitmap { size, buffer: buffer as *mut u32 };
                unsafe {
                    match import.name.as_str() {
                        "RtlSetBits" => { RtlSetBits(&header, a[1], a[2]); (3, 0) }
                        "RtlClearBits" => { RtlClearBits(&header, a[1], a[2]); (3, 0) }
                        "RtlAreBitsSet" => (3, u32::from(RtlAreBitsSet(&header, a[1], a[2]))),
                        "RtlAreBitsClear" => (3, u32::from(RtlAreBitsClear(&header, a[1], a[2]))),
                        "RtlSetAllBits" => { RtlSetAllBits(&header); (1, 0) }
                        "RtlClearAllBits" => { RtlClearAllBits(&header); (1, 0) }
                        "RtlNumberOfSetBits" => (1, RtlNumberOfSetBits(&header)),
                        _ => (1, RtlNumberOfClearBits(&header)),
                    }
                }
            }
            "RtlFindLeastSignificantBit" | "RtlFindMostSignificantBit" => {
                let input = u64::from(a[0]) | (u64::from(a[1]) << 32);
                let result = if import.name == "RtlFindLeastSignificantBit" {
                    ntdll::RtlFindLeastSignificantBit(input)
                } else {
                    ntdll::RtlFindMostSignificantBit(input)
                };
                (2, result as u32)
            }
            "RtlCreateSecurityDescriptor" => (2, unsafe {
                ntdll::create_security_descriptor(a[0] as *mut u8, a[1], true) as u32
            }),
            "RtlLengthSecurityDescriptor" | "RtlValidSecurityDescriptor" => {
                let length = unsafe { ntdll::length_security_descriptor(a[0] as *const u8, true) };
                (1, if import.name == "RtlLengthSecurityDescriptor" {
                    length.unwrap_or(0)
                } else {
                    u32::from(length.is_some())
                })
            }
            "RtlGetOwnerSecurityDescriptor" | "RtlGetGroupSecurityDescriptor" => {
                let index = usize::from(import.name == "RtlGetGroupSecurityDescriptor");
                (3, unsafe {
                    ntdll::get_security_descriptor_component(
                        a[0] as *const u8, std::ptr::null_mut(), a[1] as *mut u8,
                        a[2] as *mut u8, index, true,
                    ) as u32
                })
            }
            "RtlGetSaclSecurityDescriptor" | "RtlGetDaclSecurityDescriptor" => {
                let index = 2 + usize::from(import.name == "RtlGetDaclSecurityDescriptor");
                (4, unsafe {
                    ntdll::get_security_descriptor_component(
                        a[0] as *const u8, a[1] as *mut u8, a[2] as *mut u8,
                        a[3] as *mut u8, index, true,
                    ) as u32
                })
            }
            "RtlSetOwnerSecurityDescriptor" | "RtlSetGroupSecurityDescriptor" => {
                let index = usize::from(import.name == "RtlSetGroupSecurityDescriptor");
                (3, unsafe {
                    ntdll::set_security_descriptor_component(
                        a[0] as *mut u8, true, a[1] as usize, a[2] as u8 != 0, index, true,
                    ) as u32
                })
            }
            "RtlSetSaclSecurityDescriptor" | "RtlSetDaclSecurityDescriptor" => {
                let index = 2 + usize::from(import.name == "RtlSetDaclSecurityDescriptor");
                (4, unsafe {
                    ntdll::set_security_descriptor_component(
                        a[0] as *mut u8, a[1] as u8 != 0, a[2] as usize, a[3] as u8 != 0,
                        index, true,
                    ) as u32
                })
            }
            "RtlSetControlSecurityDescriptor" => call!(3, ntdll::RtlSetControlSecurityDescriptor, 0, 1, 2),
            "RtlGetControlSecurityDescriptor" => call!(3, ntdll::RtlGetControlSecurityDescriptor, 0, 1, 2),
            "RtlValidRelativeSecurityDescriptor" => call!(3, ntdll::RtlValidRelativeSecurityDescriptor, 0, 1, 2),
            "RtlSelfRelativeToAbsoluteSD" => (11, unsafe {
                ntdll::self_relative_to_absolute_sd32(a[0] as *const u8, a[1..11].try_into().unwrap()) as u32
            }),
            "RtlCopySecurityDescriptor" => (2, unsafe {
                ntdll::copy_security_descriptor32(
                    a[0] as *const u8, a[1] as *mut u8,
                    |size| low_allocate(allocations, size) as usize,
                    |address| { allocations.lock().unwrap().remove_heap(X86_PROCESS_HEAP, address as u32); },
                ) as u32
            }),
            "RtlMakeSelfRelativeSD" | "RtlAbsoluteToSelfRelativeSD" => (3, unsafe {
                ntdll::make_self_relative_sd32(
                    a[0] as *const u8, a[1] as *mut u8, a[2] as *mut u32,
                    import.name == "RtlAbsoluteToSelfRelativeSD",
                ) as u32
            }),
            "RtlSetInformationAcl" => call!(4, ntdll::RtlSetInformationAcl, 0, 1, 2, 3),
            "RtlMapGenericMask" => {
                unsafe { ntdll::RtlMapGenericMask(a[0] as *mut u32, a[1] as *const [u32; 4]) };
                (2, 0)
            }
            "RtlAreAllAccessesGranted" => call!(2, ntdll::RtlAreAllAccessesGranted, 0, 1),
            "RtlAreAnyAccessesGranted" => call!(2, ntdll::RtlAreAnyAccessesGranted, 0, 1),
            "RtlQueryInformationAcl" => call!(4, ntdll::RtlQueryInformationAcl, 0, 1, 2, 3),
            "RtlCreateAcl" => call!(3, ntdll::RtlCreateAcl, 0, 1, 2),
            "RtlValidAcl" => call!(1, ntdll::RtlValidAcl, 0),
            "RtlFirstFreeAce" => (2, unsafe {
                u32::from(ntdll::rtl_first_free_ace(a[0] as *const u8, a[1] as *mut u8, true))
            }),
            "RtlAddAccessAllowedAce" => call!(4, ntdll::RtlAddAccessAllowedAce, 0, 1, 2, 3),
            "RtlAddAccessAllowedAceEx" => call!(5, ntdll::RtlAddAccessAllowedAceEx, 0, 1, 2, 3, 4),
            "RtlAddAccessDeniedAce" => call!(4, ntdll::RtlAddAccessDeniedAce, 0, 1, 2, 3),
            "RtlAddAccessDeniedAceEx" => call!(5, ntdll::RtlAddAccessDeniedAceEx, 0, 1, 2, 3, 4),
            "RtlAddAccessAllowedObjectAce" => call!(7, ntdll::RtlAddAccessAllowedObjectAce, 0, 1, 2, 3, 4, 5, 6),
            "RtlAddAccessDeniedObjectAce" => call!(7, ntdll::RtlAddAccessDeniedObjectAce, 0, 1, 2, 3, 4, 5, 6),
            "RtlAddAuditAccessObjectAce" => call!(9, ntdll::RtlAddAuditAccessObjectAce, 0, 1, 2, 3, 4, 5, 6, 7, 8),
            "RtlAddAuditAccessAce" => call!(6, ntdll::RtlAddAuditAccessAce, 0, 1, 2, 3, 4, 5),
            "RtlAddAuditAccessAceEx" => call!(7, ntdll::RtlAddAuditAccessAceEx, 0, 1, 2, 3, 4, 5, 6),
            "RtlAddAce" => call!(5, ntdll::RtlAddAce, 0, 1, 2, 3, 4),
            "RtlDeleteAce" => call!(2, ntdll::RtlDeleteAce, 0, 1),
            "RtlGetAce" => (3, unsafe {
                ntdll::rtl_get_ace(a[0] as *const u8, a[1], a[2] as *mut u8, true) as u32
            }),
            "RtlConvertSidToUnicodeString" => (3, unsafe {
                ntdll::convert_sid_to_unicode(
                    a[0] as *mut u8, a[1] as *const u8, true,
                    (a[2] as u8 != 0).then_some(|size| low_allocate(allocations, size) as usize),
                ) as u32
            }),
            "RtlAllocateAndInitializeSid" => {
                let status = if a[10] == 0 {
                    0xc000_000d
                } else {
                    match unsafe {
                        ntdll::allocate_initialized_sid(
                            a[0] as *const u8, a[1] as u8, a[2..10].try_into().unwrap(),
                            |size| low_allocate(allocations, size) as usize,
                        )
                    } {
                        Ok(address) => {
                            unsafe { (a[10] as *mut u32).write_unaligned(address as u32) };
                            0
                        }
                        Err(status) => status as u32,
                    }
                };
                (11, status)
            }
            "RtlFreeSid" => {
                allocations.lock().unwrap().remove_heap(X86_PROCESS_HEAP, a[0]);
                (1, 0)
            }
            "RtlLengthRequiredSid" => call!(1, ntdll::RtlLengthRequiredSid, 0),
            "RtlLengthSid" => call!(1, ntdll::RtlLengthSid, 0),
            "RtlValidSid" => call!(1, ntdll::RtlValidSid, 0),
            "RtlEqualSid" => call!(2, ntdll::RtlEqualSid, 0, 1),
            "RtlEqualPrefixSid" => call!(2, ntdll::RtlEqualPrefixSid, 0, 1),
            "RtlCopySid" => call!(3, ntdll::RtlCopySid, 0, 1, 2),
            "RtlInitializeSid" => call!(3, ntdll::RtlInitializeSid, 0, 1, 2),
            "RtlIdentifierAuthoritySid" => call!(1, ntdll::RtlIdentifierAuthoritySid, 0),
            "RtlSubAuthorityCountSid" => call!(1, ntdll::RtlSubAuthorityCountSid, 0),
            "RtlSubAuthoritySid" => call!(2, ntdll::RtlSubAuthoritySid, 0, 1),
            "RtlCopyLuid" => {
                unsafe { ntdll::RtlCopyLuid(a[0] as *mut u64, a[1] as *const u64) };
                (2, 0)
            }
            "RtlEqualLuid" => call!(2, ntdll::RtlEqualLuid, 0, 1),
            "RtlCopyLuidAndAttributesArray" => {
                unsafe { ntdll::RtlCopyLuidAndAttributesArray(a[0], a[1] as *const [u32; 3], a[2] as *mut [u32; 3]) };
                (3, 0)
            }
            "RtlUniform" => call!(1, ntdll::RtlUniform, 0),
            "RtlComputeCrc32" => call!(3, ntdll::RtlComputeCrc32, 0, 1, 2),
            "RtlGetCurrentPeb" => (0, TEB32_PEB.get()),
            "RtlGetNtGlobalFlags" => {
                let peb = TEB32_PEB.get();
                let flags = if peb == 0 { 0 } else {
                    unsafe { ((peb + 0x68) as *const u32).read_unaligned() }
                };
                (0, flags)
            }
            "RtlGetLastNtStatus" => call!(0, ntdll::RtlGetLastNtStatus),
            "RtlGetLastWin32Error" => call!(0, ntdll::RtlGetLastWin32Error),
            "RtlNtStatusToDosError" => call!(1, ntdll::RtlNtStatusToDosError, 0),
            "RtlNtStatusToDosErrorNoTeb" => call!(1, ntdll::RtlNtStatusToDosErrorNoTeb, 0),
            "RtlSetLastWin32Error" | "RtlRestoreLastWin32Error" => {
                ntdll::RtlSetLastWin32Error(a[0]);
                (1, 0)
            }
            "RtlSetLastWin32ErrorAndNtStatusFromNtStatus" => {
                ntdll::RtlSetLastWin32ErrorAndNtStatusFromNtStatus(a[0] as i32);
                (1, 0)
            }
            "RtlCompareMemory" => call!(3, ntdll::RtlCompareMemory, 0, 1, 2),
            "RtlCompareMemoryUlong" => call!(3, ntdll::RtlCompareMemoryUlong, 0, 1, 2),
            "RtlFillMemoryUlong" => {
                unsafe { ntdll::RtlFillMemoryUlong(a[0] as *mut u32, a[1] as usize, a[2]) };
                (3, 0)
            }
            "RtlTimeFieldsToTime" => call!(2, ntdll::RtlTimeFieldsToTime, 0, 1),
            "RtlTimeToTimeFields" | "RtlTimeToElapsedTimeFields" => {
                let convert = if import.name == "RtlTimeToTimeFields" {
                    ntdll::RtlTimeToTimeFields
                } else {
                    ntdll::RtlTimeToElapsedTimeFields
                };
                unsafe { convert(a[0] as *const i64, a[1] as *mut i16) };
                (2, 0)
            }
            "RtlTimeToSecondsSince1970" => call!(2, ntdll::RtlTimeToSecondsSince1970, 0, 1),
            "RtlSecondsSince1970ToTime" => {
                unsafe { ntdll::RtlSecondsSince1970ToTime(a[0], a[1] as *mut i64) };
                (2, 0)
            }
            "RtlTimeToSecondsSince1980" => call!(2, ntdll::RtlTimeToSecondsSince1980, 0, 1),
            "RtlSecondsSince1980ToTime" => {
                unsafe { ntdll::RtlSecondsSince1980ToTime(a[0], a[1] as *mut i64) };
                (2, 0)
            }
            "NtYieldExecution" | "ZwYieldExecution" => (0, ntdll::NtYieldExecution() as u32),
            "NtDelayExecution" | "ZwDelayExecution" => (2, unsafe {
                ntdll::NtDelayExecution(0, a[1] as *const i64) as u32
            }),
            "NtQueryPerformanceCounter" => call!(2, ntdll::NtQueryPerformanceCounter, 0, 1),
            "NtQuerySystemTime" => call!(1, ntdll::NtQuerySystemTime, 0),
            "RtlQueryPerformanceCounter" => call!(1, k::QueryPerformanceCounter, 0),
            "RtlQueryPerformanceFrequency" => call!(1, k::QueryPerformanceFrequency, 0),
            "NtWaitForSingleObject" => (3, unsafe {
                ntdll::NtWaitForSingleObject(x86_handle(a[0]), 0, a[2] as *const i64) as u32
            }),
            "NtWaitForMultipleObjects" => {
                if !(1..=64).contains(&a[0]) || a[1] == 0 {
                    return Some((5, ntdll::STATUS_INVALID_PARAMETER as u32));
                }
                let handles: Vec<_> = (0..a[0])
                    .map(|i| unsafe { x86_handle((a[1] as *const u32).add(i as usize).read_unaligned()) })
                    .collect();
                (5, unsafe {
                    ntdll::NtWaitForMultipleObjects(a[0], handles.as_ptr(), a[2], 0, a[4] as *const i64) as u32
                })
            }
            "RtlWaitOnAddress" => call!(4, ntdll::RtlWaitOnAddress, 0, 1, 2, 3),
            "RtlWakeAddressSingle" | "RtlWakeAddressAll" => {
                unsafe { wake_address32(a[0], import.name.ends_with("All")) };
                (1, 0)
            }
            "RtlInitializeConditionVariable" | "RtlWakeConditionVariable" | "RtlWakeAllConditionVariable" => {
                (1, unsafe { condition_variable32(&import.name[3..], a[0]) })
            }
            "RtlSleepConditionVariableCS" => {
                let millis = unsafe { ntdll::wait_timeout_millis(a[2] as *const i64) };
                let status = ntdll::win32_wait_status(|| unsafe {
                    mead_winapi::sync::sleep_condition_variable_cs32(a[0] as *mut u32, a[1] as *mut u8, millis)
                });
                (3, status as u32)
            }
            "RtlInitializeCriticalSection" | "RtlInitializeCriticalSectionAndSpinCount" | "RtlInitializeCriticalSectionEx" => {
                let count = match import.name.as_str() {
                    "RtlInitializeCriticalSectionEx" => 3,
                    "RtlInitializeCriticalSectionAndSpinCount" => 2,
                    _ => 1,
                };
                let spin = if count > 1 { a[1] } else { 0 };
                unsafe { initialize_critical_section32(a[0], spin) };
                (count, 0)
            }
            "RtlDeleteCriticalSection" => call!(1, ntdll::RtlDeleteCriticalSection, 0),
            "RtlEnterCriticalSection" => call!(1, ntdll::RtlEnterCriticalSection, 0),
            "RtlLeaveCriticalSection" => call!(1, ntdll::RtlLeaveCriticalSection, 0),
            "RtlIsCriticalSectionLocked" => call!(1, ntdll::RtlIsCriticalSectionLocked, 0),
            "RtlIsCriticalSectionLockedByThread" => call!(1, ntdll::RtlIsCriticalSectionLockedByThread, 0),
            "RtlTryEnterCriticalSection" => call!(1, ntdll::RtlTryEnterCriticalSection, 0),
            "RtlSetCriticalSectionSpinCount" => (2, unsafe {
                k::set_critical_section_spin_count(a[0] as *mut u8, a[1], true)
            }),
            "RtlValidateUnicodeString" => (2, unsafe {
                ntdll::validate_unicode_string(a[0], a[1] as *const u8, true) as u32
            }),
            "RtlFindCharInUnicodeString" => (4, unsafe {
                ntdll::find_unicode_char(a[0], a[1] as *const u8, a[2] as *const u8, a[3] as *mut u16, true) as u32
            }),
            "RtlHashUnicodeString" => (4, unsafe {
                ntdll::hash_unicode_string(a[0] as *const u8, a[1] as u8, a[2], a[3] as *mut u32, true) as u32
            }),
            "RtlUpcaseUnicodeString" | "RtlDowncaseUnicodeString" => {
                let source = a[1] as *const u8;
                let destination = a[0] as *mut u8;
                let upper = import.name == "RtlUpcaseUnicodeString";
                if a[2] as u8 == 0 {
                    return Some((3, unsafe { ntdll::convert_unicode_case(destination, source, upper, true) as u32 }));
                }
                if destination.is_null() || source.is_null() {
                    return Some((3, 0xc000_000d));
                }
                let (_, length, capacity) = match unsafe { ntdll::duplicate_unicode_layout(0, source, true) } {
                    Ok(layout) => layout,
                    Err(status) => return Some((3, status as u32)),
                };
                let buffer = if capacity == 0 { 0 } else { low_allocate(allocations, usize::from(capacity)) };
                if buffer == 0 && capacity != 0 {
                    return Some((3, 0xc000_0017));
                }
                let mut header = [u32::from(length) | (u32::from(capacity) << 16), buffer];
                let status = unsafe {
                    ntdll::convert_unicode_case(header.as_mut_ptr().cast(), source, upper, true)
                };
                unsafe { destination.cast::<[u32; 2]>().write_unaligned(header) };
                (3, status as u32)
            }
            "RtlUpcaseUnicodeChar" => call!(1, ntdll::RtlUpcaseUnicodeChar, 0),
            "RtlDowncaseUnicodeChar" => call!(1, ntdll::RtlDowncaseUnicodeChar, 0),
            "RtlCompareUnicodeStrings" => call!(5, ntdll::RtlCompareUnicodeStrings, 0, 1, 2, 3, 4),
            "RtlIsTextUnicode" => call!(3, ntdll::RtlIsTextUnicode, 0, 1, 2),
            "RtlAnsiCharToUnicodeChar" => {
                let cursor = a[0] as *mut u32;
                let source = unsafe { cursor.read_unaligned() };
                let (character, consumed) = unsafe { ntdll::ansi_char_to_unicode(source as *const u8) };
                unsafe { cursor.write_unaligned(source + consumed as u32) };
                (1, u32::from(character))
            }
            "RtlEqualComputerName" | "RtlEqualDomainName" => (2, unsafe {
                u32::from(ntdll::equal_oem_names(a[0] as *const u8, a[1] as *const u8, true))
            }),
            "RtlCompareUnicodeString" | "RtlEqualUnicodeString" | "RtlPrefixUnicodeString" => {
                let (left, left_length) = unsafe { ntdll::counted_unicode_string(a[0] as *const u8, true) };
                let (right, right_length) = unsafe { ntdll::counted_unicode_string(a[1] as *const u8, true) };
                let prefix = import.name == "RtlPrefixUnicodeString";
                let comparison = unsafe {
                    ntdll::RtlCompareUnicodeStrings(
                        left, left_length, right, if prefix { right_length.min(left_length) } else { right_length },
                        a[2] as u8,
                    )
                };
                (3, if import.name == "RtlCompareUnicodeString" { comparison as u32 } else { u32::from(comparison == 0) })
            }
            "RtlGUIDFromString" => (2, unsafe {
                ntdll::guid_from_counted_unicode(a[0] as *const u8, a[1] as *mut [u8; 16], true) as u32
            }),
            "RtlStringFromGUID" => {
                if a[0] == 0 || a[1] == 0 {
                    return Some((2, 0xc000_000d));
                }
                let buffer = low_allocate(allocations, 78);
                if buffer == 0 {
                    return Some((2, 0xc000_0017));
                }
                unsafe {
                    mead_winapi::ole::StringFromGUID2(a[0] as *const u8, buffer as *mut u16, 39);
                    (a[1] as *mut [u32; 2]).write_unaligned([0x004e_004c, buffer]);
                }
                (2, 0)
            }
            "RtlIntegerToUnicodeString" => (3, unsafe {
                ntdll::integer_to_unicode(u64::from(a[0]), a[1], a[2] as *mut u8, true) as u32
            }),
            "RtlCharToInteger" => call!(3, ntdll::RtlCharToInteger, 0, 1, 2),
            "RtlIntegerToChar" => call!(4, ntdll::RtlIntegerToChar, 0, 1, 2, 3),
            "RtlLargeIntegerToChar" => call!(4, ntdll::RtlLargeIntegerToChar, 0, 1, 2, 3),
            "RtlInt64ToUnicodeString" => {
                let value = u64::from(a[0]) | (u64::from(a[1]) << 32);
                (4, unsafe { ntdll::integer_to_unicode(value, a[2], a[3] as *mut u8, true) as u32 })
            }
            "RtlUnicodeStringToInteger" => (3, unsafe {
                ntdll::unicode_to_integer(a[0] as *const u8, a[1], a[2] as *mut u32, true) as u32
            }),
            "RtlCopyUnicodeString" => {
                unsafe { ntdll::copy_counted_unicode(a[0] as *mut u8, a[1] as *const u8, true) };
                (2, 0)
            }
            "RtlAppendUnicodeToString" => (2, unsafe {
                ntdll::append_terminated_unicode(a[0] as *mut u8, a[1] as *const u16, true) as u32
            }),
            "RtlAppendUnicodeStringToString" => {
                let (source, length) = unsafe { ntdll::counted_unicode_string(a[1] as *const u8, true) };
                (2, unsafe { ntdll::append_counted_unicode(a[0] as *mut u8, source, length, true) as u32 })
            }
            "RtlAppendAsciizToString" | "RtlAppendStringToString" => (2, unsafe {
                ntdll::append_ansi_string(
                    a[0] as *mut u8, a[1] as *const u8, import.name == "RtlAppendAsciizToString", true,
                ) as u32
            }),
            "RtlUpperChar" => (1, ntdll::RtlUpperChar(a[0] as u8) as u32),
            "RtlCopyString" | "RtlUpperString" => {
                unsafe {
                    ntdll::copy_ansi_string(
                        a[0] as *mut u8, a[1] as *const u8, import.name == "RtlUpperString", true,
                    )
                };
                (2, 0)
            }
            "RtlCompareString" | "RtlEqualString" | "RtlPrefixString" => {
                let result = unsafe {
                    ntdll::compare_ansi_strings(
                        a[0] as *const u8, a[1] as *const u8, a[2] as u8 != 0,
                        import.name == "RtlPrefixString", true,
                    )
                };
                (3, if import.name == "RtlCompareString" { result as u32 } else { u32::from(result == 0) })
            }
            "RtlInitAnsiString" | "RtlInitAnsiStringEx" | "RtlInitString" => {
                let strict = import.name == "RtlInitAnsiStringEx";
                let status = unsafe {
                    ntdll::init_ansi_string(a[0] as *mut u8, a[1] as *const u8, strict, true)
                };
                (2, if strict { status as u32 } else { 0 })
            }
            "RtlInitUnicodeString" | "RtlInitUnicodeStringEx" => {
                let strict = import.name == "RtlInitUnicodeStringEx";
                let status = if a[0] == 0 {
                    if strict { 0xc000_000d } else { 0 }
                } else {
                    match unsafe { ntdll::unicode_string_lengths(a[1] as *const u16, strict) } {
                        Ok(lengths) => {
                            unsafe { (a[0] as *mut [u32; 2]).write_unaligned([lengths, a[1]]) };
                            0
                        }
                        Err(status) => status as u32,
                    }
                };
                (2, status)
            }
            "RtlCreateUnicodeStringFromAsciiz" => {
                let created = a[1] != 0 && unsafe {
                    let text = CStr::from_ptr(a[1] as *const i8).to_string_lossy();
                    allocate_unicode_string32(allocations, a[0], &text).is_some()
                };
                (2, u32::from(created))
            }
            "RtlEraseUnicodeString" => {
                unsafe { ntdll::erase_unicode_string(a[0] as *mut u8, true) };
                (1, 0)
            }
            "RtlCreateUnicodeString" | "RtlDuplicateUnicodeString" => {
                let create = import.name == "RtlCreateUnicodeString";
                let (argc, output, layout) = if create {
                    if a[0] == 0 || a[1] == 0 {
                        return Some((2, 0));
                    }
                    let source = a[1] as *const u16;
                    let layout = unsafe { ntdll::unicode_string_lengths(source, true) }
                        .map(|lengths| (source, lengths as u16, (lengths >> 16) as u16));
                    (2, a[0], layout)
                } else {
                    if a[2] == 0 {
                        return Some((3, 0xc000_000d));
                    }
                    (3, a[2], unsafe { ntdll::duplicate_unicode_layout(a[0], a[1] as *const u8, true) })
                };
                let (source, length, capacity) = match layout {
                    Ok(layout) => layout,
                    Err(status) => return Some((argc, if create { 0 } else { status as u32 })),
                };
                let buffer = if capacity == 0 {
                    0
                } else {
                    let buffer = low_allocate(allocations, usize::from(capacity));
                    if buffer == 0 {
                        return Some((argc, if create { 0 } else { 0xc000_0017 }));
                    }
                    if length != 0 {
                        unsafe {
                            ptr::copy_nonoverlapping(source.cast::<u8>(), buffer as *mut u8, usize::from(length));
                        }
                    }
                    if capacity > length {
                        unsafe { ((buffer as *mut u8).add(usize::from(length)).cast::<u16>()).write_unaligned(0) };
                    }
                    buffer
                };
                let lengths = u32::from(length) | (u32::from(capacity) << 16);
                unsafe { (output as *mut [u32; 2]).write_unaligned([lengths, buffer]) };
                (argc, u32::from(create))
            }
            "RtlAnsiStringToUnicodeSize" | "RtlOemStringToUnicodeSize"
            | "RtlxAnsiStringToUnicodeSize" | "RtlxOemStringToUnicodeSize" => (1, unsafe {
                ntdll::ansi_string_to_unicode_size(a[0] as *const u8, true)
            }),
            "RtlUnicodeStringToAnsiSize" | "RtlUnicodeStringToOemSize"
            | "RtlxUnicodeStringToAnsiSize" | "RtlxUnicodeStringToOemSize" => (1, unsafe {
                ntdll::unicode_string_to_ansi_size(a[0] as *const u8, true)
            }),
            "RtlMultiByteToUnicodeN" | "RtlOemToUnicodeN" => (5, unsafe {
                ntdll::RtlMultiByteToUnicodeN(
                    a[0] as *mut u16, a[1], a[2] as *mut u32, a[3] as *const u8, a[4],
                ) as u32
            }),
            "RtlUnicodeToMultiByteN" | "RtlUnicodeToOemN" => (5, unsafe {
                ntdll::RtlUnicodeToMultiByteN(
                    a[0] as *mut u8, a[1], a[2] as *mut u32, a[3] as *const u16, a[4],
                ) as u32
            }),
            "RtlUTF8ToUnicodeN" => (5, unsafe {
                ntdll::RtlUTF8ToUnicodeN(a[0] as *mut u16, a[1], a[2] as *mut u32, a[3] as *const u8, a[4]) as u32
            }),
            "RtlUnicodeToUTF8N" => (5, unsafe {
                ntdll::RtlUnicodeToUTF8N(a[0] as *mut u8, a[1], a[2] as *mut u32, a[3] as *const u16, a[4]) as u32
            }),
            "RtlAnsiStringToUnicodeString" | "RtlOemStringToUnicodeString" => (3, unsafe {
                ntdll::ansi_to_unicode_string(
                    a[0] as *mut u8, a[1] as *const u8, true,
                    (a[2] as u8 != 0).then_some(|size| low_allocate(allocations, size) as usize),
                ) as u32
            }),
            "RtlUnicodeStringToAnsiString" | "RtlUnicodeStringToOemString"
            | "RtlUpcaseUnicodeStringToAnsiString" | "RtlUpcaseUnicodeStringToOemString"
            | "RtlUnicodeStringToCountedOemString" | "RtlUpcaseUnicodeStringToCountedOemString" => (3, unsafe {
                ntdll::unicode_to_ansi_string(
                    a[0] as *mut u8, a[1] as *const u8, import.name.starts_with("RtlUpcase"),
                    !import.name.ends_with("ToCountedOemString"), true,
                    (a[2] as u8 != 0).then_some(|size| low_allocate(allocations, size) as usize),
                ) as u32
            }),
            "RtlUpcaseUnicodeToMultiByteN" | "RtlUpcaseUnicodeToOemN" => (5, unsafe {
                ntdll::RtlUpcaseUnicodeToMultiByteN(
                    a[0] as *mut u8, a[1], a[2] as *mut u32, a[3] as *const u16, a[4],
                ) as u32
            }),
            "RtlMultiByteToUnicodeSize" => (3, unsafe {
                ntdll::RtlMultiByteToUnicodeSize(a[0] as *mut u32, a[1] as *const u8, a[2]) as u32
            }),
            "RtlUnicodeToMultiByteSize" => (3, unsafe {
                ntdll::RtlUnicodeToMultiByteSize(a[0] as *mut u32, a[1] as *const u16, a[2]) as u32
            }),
            "RtlFreeUnicodeString" | "RtlFreeAnsiString" | "RtlFreeOemString" => {
                if a[0] != 0 {
                    let descriptor = a[0] as *mut [u32; 2];
                    let [_, buffer] = unsafe { descriptor.read_unaligned() };
                    if buffer != 0 || import.name == "RtlFreeUnicodeString" {
                        allocations.lock().unwrap().remove_heap(X86_PROCESS_HEAP, buffer);
                        unsafe { descriptor.write_unaligned([0; 2]) };
                    }
                }
                (1, 0)
            }
            "RtlValidateHeap" => (3, allocations.lock().unwrap().validate_heap(a[0], a[2]).into()),
            "RtlFreeHeap" => {
                let heap = if a[0] == 0 { X86_PROCESS_HEAP } else { a[0] };
                (3, allocations.lock().unwrap().remove_heap(heap, a[2]).is_some().into())
            }
            "RtlDosPathNameToNtPathName_U" => {
                (4, u32::from(unsafe { dos_path_to_nt_string32(allocations, a) }))
            }
            "RtlDosPathNameToRelativeNtPathName_U_WithStatus" => {
                let ok = unsafe { dos_path_to_nt_string32(allocations, a) };
                (4, if ok { 0 } else { 0xc000_0034 })
            }
            "NtQueryDirectoryFile" | "NtQueryDirectoryFileEx" => {
                let mut name = [0usize; 2];
                let filename = if a[9] == 0 {
                    std::ptr::null()
                } else {
                    let source = a[9] as *const u32;
                    unsafe {
                        name[0] = source.read_unaligned() as usize;
                        name[1] = source.add(1).read_unaligned() as usize;
                    }
                    name.as_ptr().cast()
                };
                let mut native_status = [usize::MAX; 2];
                let iosb = native_status.as_mut_ptr().cast();
                let (count, status) = unsafe {
                    if import.name == "NtQueryDirectoryFileEx" {
                        (10, ntdll::NtQueryDirectoryFileEx(
                            a[0] as usize, 0, a[2] as usize, a[3] as usize,
                            iosb, a[5] as *mut u8, a[6], a[7], a[8], filename,
                        ))
                    } else {
                        (11, ntdll::NtQueryDirectoryFile(
                            a[0] as usize, 0, a[2] as usize, a[3] as usize,
                            iosb, a[5] as *mut u8, a[6], a[7], a[8] as u8, filename, a[10] as u8,
                        ))
                    }
                };
                if native_status[1] != usize::MAX {
                    write_file_status32(a[4], native_status);
                    if a[1] != 0 && (count == 11 || a[8] & !0x13 == 0) {
                        mead_winapi::sync::SetEvent(a[1] as usize);
                    }
                }
                (count, status as u32)
            }
            "NtFsControlFile" => {
                let mut native_status = [usize::MAX; 2];
                let iosb = if a[4] == 0 { std::ptr::null_mut() } else { native_status.as_mut_ptr().cast() };
                let status = unsafe {
                    ntdll::NtFsControlFile(
                        a[0] as usize, 0, a[2] as usize, a[3] as usize, iosb,
                        a[5], a[6] as *const u8, a[7], a[8] as *mut u8, a[9],
                    )
                };
                if native_status[1] != usize::MAX {
                    write_file_status32(a[4], native_status);
                    if a[1] != 0 && a[2] == 0 && mead_winapi::storage::supports_file_control(a[5]) {
                        let previous_error = mead_rt::guest_last_error();
                        mead_winapi::sync::SetEvent(a[1] as usize);
                        mead_rt::set_guest_last_error(previous_error);
                    }
                }
                (10, status as u32)
            }
            "NtOpenFile" => {
                if a[0] == 0 || a[3] == 0 {
                    return Some((6, 0xc000_000d));
                }
                let result = unsafe { ntdll::open_file32(a[2] as *const u8, a[1], a[4], a[5]) };
                match result {
                    Ok(handle) => {
                        unsafe { (a[0] as *mut u32).write_unaligned(handle as u32) };
                        write_file_status32(a[3], [0, 1]); // FILE_OPENED
                        (6, 0)
                    }
                    Err(status) => {
                        write_file_status32(a[3], [status as usize, 0]);
                        (6, status as u32)
                    }
                }
            }
            "NtWriteFile" => {
                if a[4] == 0 || (a[5] == 0 && a[6] != 0) {
                    return Some((9, 0xc000_000d));
                }
                if a[2] != 0 {
                    return Some((9, 0xc000_00bb)); // APC completion requires a guest callback.
                }
                let position = (a[7] != 0).then(|| unsafe { (a[7] as *const i64).read_unaligned() });
                if position.is_some_and(|position| position < -2) {
                    return Some((9, 0xc000_000d));
                }
                let result = unsafe { f::nt_write_file_sync(x86_handle(a[0]), a[5] as *const u8, a[6], position) };
                let (status, written) = match result {
                    Ok(written) => (0, written),
                    Err(status) => (status, 0),
                };
                write_file_status32(a[4], [status as usize, written as usize]);
                if a[1] != 0 && status == 0 {
                    mead_winapi::sync::SetEvent(x86_handle(a[1]));
                }
                (9, status)
            }
            "NtQueryAttributesFile" | "NtQueryFullAttributesFile" => {
                let full = import.name == "NtQueryFullAttributesFile";
                (2, unsafe { ntdll::query_file_attributes(a[0] as *const u8, a[1] as *mut u8, full, true) } as u32)
            }
            "NtQueryInformationFile" | "NtQueryVolumeInformationFile" | "NtSetInformationFile" | "NtFlushBuffersFile" | "NtFlushBuffersFileEx" => {
                let mut native_status = [usize::MAX; 2];
                let iosb = native_status.as_mut_ptr().cast();
                let guest_status = if import.name == "NtFlushBuffersFileEx" { a[4] } else { a[1] };
                let iosb = if guest_status == 0 { std::ptr::null_mut() } else { iosb };
                let (count, status) = unsafe {
                    match import.name.as_str() {
                        "NtQueryInformationFile" => (5, ntdll::NtQueryInformationFile(a[0] as usize, iosb, a[2] as *mut u8, a[3], a[4])),
                        "NtQueryVolumeInformationFile" => (5, ntdll::NtQueryVolumeInformationFile(a[0] as usize, iosb, a[2] as *mut u8, a[3], a[4])),
                        "NtSetInformationFile" => (5, ntdll::NtSetInformationFile(a[0] as usize, iosb, a[2] as *const u8, a[3], a[4])),
                        "NtFlushBuffersFile" => (2, ntdll::NtFlushBuffersFile(a[0] as usize, iosb)),
                        "NtFlushBuffersFileEx" => (5, ntdll::NtFlushBuffersFileEx(a[0] as usize, a[1], a[2] as *const u8, a[3], iosb)),
                        _ => unreachable!(),
                    }
                };
                // Some failures return without completing the I/O status block.
                if native_status[1] != usize::MAX {
                    write_file_status32(guest_status, native_status);
                }
                (count, status as u32)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("rpcrt4.dll") && import.name == "UuidCreate" {
        return Some(call!(1, mead_winapi::rpcrt::UuidCreate, 0));
    }
    if dll.eq_ignore_ascii_case("crypt32.dll") {
        use mead_winapi::crypt32;
        return Some(match import.name.as_str() {
            "CryptProtectMemory" => call!(3, crypt32::CryptProtectMemory, 0, 1, 2),
            "CryptUnprotectMemory" => call!(3, crypt32::CryptUnprotectMemory, 0, 1, 2),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("advapi32.dll") || dll.eq_ignore_ascii_case("sechost.dll") {
        use mead_winapi::advapi32 as api;
        match import.name.as_str() {
            "LookupAccountSidLocalA" => return Some(call!(6, api::LookupAccountSidLocalA, 0, 1, 2, 3, 4, 5)),
            "LookupAccountSidLocalW" => return Some(call!(6, api::LookupAccountSidLocalW, 0, 1, 2, 3, 4, 5)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("advapi32.dll") {
        if let Some(result) = unsafe { cryptoapi::dispatch(&import.name, a) } {
            return Some(result);
        }
        if let Some(result) = unsafe { security::dispatch(&import.name, a, allocations) } {
            return Some(result);
        }

        use mead_winapi::advapi32 as reg;
        return Some(match import.name.as_str() {
            "AdjustTokenPrivileges" => (6, unsafe {
                k::AdjustTokenPrivileges(x86_handle(a[0]), a[1] as i32, a[2] as *const u8,
                    a[3], a[4] as *mut u8, a[5] as *mut u32)
            } as u32),
            "LookupPrivilegeValueW" => call!(3, mead_winapi::advapi32::LookupPrivilegeValueW, 0, 1, 2),
            "GetSecurityDescriptorRMControl" => call!(2, reg::GetSecurityDescriptorRMControl, 0, 1),
            "SetSecurityDescriptorRMControl" => call!(2, reg::SetSecurityDescriptorRMControl, 0, 1),
            "GetSecurityDescriptorLength" => (1, unsafe {
                mead_winapi::ntdll::length_security_descriptor(a[0] as *const u8, true).unwrap_or(0)
            }),
            "SetSecurityDescriptorControl" => {
                let (_, status) = call!(3, mead_winapi::ntdll::RtlSetControlSecurityDescriptor, 0, 1, 2);
                if status != 0 {
                    mead_rt::set_guest_last_error(mead_winapi::ntdll::RtlNtStatusToDosError(status as i32));
                }
                (3, u32::from(status == 0))
            }
            "SetAclInformation" => call!(4, reg::SetAclInformation, 0, 1, 2, 3),
            "GetWindowsAccountDomainSid" => call!(3, reg::GetWindowsAccountDomainSid, 0, 1, 2),
            "EqualDomainSid" => call!(3, reg::EqualDomainSid, 0, 1, 2),
            "CreateWellKnownSid" => call!(4, reg::CreateWellKnownSid, 0, 1, 2, 3),
            "IsWellKnownSid" => call!(2, reg::IsWellKnownSid, 0, 1),
            "InitializeSid" => call!(3, reg::InitializeSid, 0, 1, 2),
            "EqualPrefixSid" => call!(2, reg::EqualPrefixSid, 0, 1),
            "GetSidLengthRequired" => call!(1, reg::GetSidLengthRequired, 0),
            "GetSidIdentifierAuthority" => call!(1, mead_winapi::ntdll::RtlIdentifierAuthoritySid, 0),
            "GetSidSubAuthority" => call!(2, reg::GetSidSubAuthority, 0, 1),
            "GetSidSubAuthorityCount" => call!(1, reg::GetSidSubAuthorityCount, 0),
            "CopySid" => call!(3, reg::CopySid, 0, 1, 2),
            "GetLengthSid" => call!(1, reg::GetLengthSid, 0),
            "IsValidSid" => call!(1, reg::IsValidSid, 0),
            "IsValidAcl" => call!(1, reg::IsValidAcl, 0),
            "GetAce" => {
                let mut ace = 0;
                let output = if a[2] == 0 { std::ptr::null_mut() } else { &mut ace };
                let success = unsafe { reg::GetAce(a[0] as *const u8, a[1], output) };
                if success != 0 {
                    unsafe { (a[2] as *mut u32).write_unaligned(ace as u32) };
                }
                (3, success as u32)
            }
            "GetAclInformation" => call!(4, reg::GetAclInformation, 0, 1, 2, 3),
            "DeleteAce" => call!(2, reg::DeleteAce, 0, 1),
            "FindFirstFreeAce" => (2, unsafe {
                reg::find_first_free_ace(a[0] as *const u8, a[1] as *mut u8, true) as u32
            }),
            "AddAccessAllowedAce" => call!(4, reg::AddAccessAllowedAce, 0, 1, 2, 3),
            "AddAccessAllowedAceEx" => call!(5, reg::AddAccessAllowedAceEx, 0, 1, 2, 3, 4),
            "AddAccessDeniedAce" => call!(4, reg::AddAccessDeniedAce, 0, 1, 2, 3),
            "AddAccessDeniedAceEx" => call!(5, reg::AddAccessDeniedAceEx, 0, 1, 2, 3, 4),
            "AddAccessAllowedObjectAce" => call!(7, reg::AddAccessAllowedObjectAce, 0, 1, 2, 3, 4, 5, 6),
            "AddAccessDeniedObjectAce" => call!(7, reg::AddAccessDeniedObjectAce, 0, 1, 2, 3, 4, 5, 6),
            "AddAuditAccessObjectAce" => call!(9, reg::AddAuditAccessObjectAce, 0, 1, 2, 3, 4, 5, 6, 7, 8),
            "AddAuditAccessAce" => call!(6, reg::AddAuditAccessAce, 0, 1, 2, 3, 4, 5),
            "AddAuditAccessAceEx" => call!(7, reg::AddAuditAccessAceEx, 0, 1, 2, 3, 4, 5, 6),
            "AddMandatoryAce" => call!(5, reg::AddMandatoryAce, 0, 1, 2, 3, 4),
            "MapGenericMask" => {
                unsafe { mead_winapi::ntdll::RtlMapGenericMask(a[0] as *mut u32, a[1] as *const [u32; 4]) };
                (2, 0)
            }
            "AddAce" => call!(5, reg::AddAce, 0, 1, 2, 3, 4),
            "MakeSelfRelativeSD" | "MakeAbsoluteSD" => {
                let (count, status) = if import.name == "MakeSelfRelativeSD" {
                    (3, unsafe {
                        mead_winapi::ntdll::make_self_relative_sd32(
                            a[0] as *const u8, a[1] as *mut u8, a[2] as *mut u32, false,
                        )
                    })
                } else {
                    (11, unsafe {
                        mead_winapi::ntdll::self_relative_to_absolute_sd32(
                            a[0] as *const u8, a[1..11].try_into().unwrap(),
                        )
                    })
                };
                if status != 0 {
                    mead_rt::set_guest_last_error(mead_winapi::ntdll::RtlNtStatusToDosError(status));
                }
                (count, u32::from(status == 0))
            }
            "LookupAccountSidW" => call!(7, reg::LookupAccountSidW, 0, 1, 2, 3, 4, 5, 6),
            "LookupAccountSidA" => call!(7, reg::LookupAccountSidA, 0, 1, 2, 3, 4, 5, 6),
            "LookupAccountNameA" => call!(7, reg::LookupAccountNameA, 0, 1, 2, 3, 4, 5, 6),
            "LookupAccountNameW" => call!(7, reg::LookupAccountNameW, 0, 1, 2, 3, 4, 5, 6),
            "EncryptFileW" => call!(1, reg::EncryptFileW, 0),
            "EncryptFileA" => call!(1, reg::EncryptFileA, 0),
            "DecryptFileA" => call!(2, reg::DecryptFileA, 0, 1),
            "FileEncryptionStatusA" => call!(2, reg::FileEncryptionStatusA, 0, 1),
            "DecryptFileW" => call!(2, reg::DecryptFileW, 0, 1),
            "FileEncryptionStatusW" => call!(2, reg::FileEncryptionStatusW, 0, 1),
            "DuplicateEncryptionInfoFile" => call!(5, reg::DuplicateEncryptionInfoFile, 0, 1, 2, 3, 4),
            "RegOpenKeyA" | "RegOpenKeyW" | "RegOpenKeyExA" | "RegOpenKeyExW" => {
                let count = if import.name.contains("Ex") { 5 } else { 3 };
                let output = a[count - 1] as *mut u32;
                let mut key = 0;
                let status = if output.is_null() {
                    87
                } else if import.name.ends_with('A') {
                    unsafe { reg::RegOpenKeyA(a[0] as usize, a[1] as *const u8, &mut key) }
                } else {
                    unsafe { reg::open_existing_key(a[0] as usize, a[1] as *const u16, &mut key) }
                };
                if status == 0 {
                    unsafe { output.write_unaligned(key as u32) };
                }
                (count as u32, status as u32)
            }
            "RegCreateKeyA" | "RegCreateKeyW" | "RegCreateKeyExA" | "RegCreateKeyExW" => {
                let extended = import.name.contains("Ex");
                let ansi = import.name.ends_with('A');
                let (count, output) = if extended { (9, a[7]) } else { (3, a[2]) };
                let mut key = 0;
                let status = if output == 0 {
                    87
                } else if extended && a[6] != 0 {
                    50 // ERROR_NOT_SUPPORTED
                } else {
                    unsafe {
                        match (extended, ansi) {
                            (false, true) => reg::RegCreateKeyA(a[0] as usize, a[1] as *const u8, &mut key),
                            (false, false) => reg::RegCreateKeyW(a[0] as usize, a[1] as *const u16, &mut key),
                            (true, true) => reg::RegCreateKeyExA(a[0] as usize, a[1] as *const u8, a[2],
                                a[3] as *const u8, a[4], a[5], ptr::null(), &mut key, a[8] as *mut u32),
                            (true, false) => reg::RegCreateKeyExW(a[0] as usize, a[1] as *const u16, a[2],
                                a[3] as *const u16, a[4], a[5], ptr::null(), &mut key, a[8] as *mut u32),
                        }
                    }
                };
                if status == 0 {
                    unsafe { (output as *mut u32).write_unaligned(key as u32) };
                }
                (count, status as u32)
            }
            "RegEnumKeyA" => call!(4, reg::RegEnumKeyA, 0, 1, 2, 3),
            "RegEnumKeyW" => call!(4, reg::RegEnumKeyW, 0, 1, 2, 3),
            "RegEnumKeyExA" => call!(8, reg::RegEnumKeyExA, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegEnumValueA" => call!(8, reg::RegEnumValueA, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegEnumKeyExW" => call!(8, reg::RegEnumKeyExW, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegEnumValueW" => call!(8, reg::RegEnumValueW, 0, 1, 2, 3, 4, 5, 6, 7),
            "RegQueryInfoKeyA" => call!(12, reg::RegQueryInfoKeyA, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
            "RegQueryInfoKeyW" => call!(12, reg::RegQueryInfoKeyW, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
            "RegSetValueExA" => call!(6, reg::RegSetValueExA, 0, 1, 2, 3, 4, 5),
            "RegQueryValueExA" => call!(6, reg::RegQueryValueExA, 0, 1, 2, 3, 4, 5),
            "RegDeleteValueA" => call!(2, reg::RegDeleteValueA, 0, 1),
            "RegQueryMultipleValuesA" | "RegQueryMultipleValuesW" => (5, unsafe {
                reg::query_multiple_registry_values(a[0] as usize, a[1] as *mut u8, a[2],
                    a[3] as *mut u8, a[4] as *mut u32, import.name.ends_with('A'), true) as u32
            }),
            "RegQueryValueExW" => call!(6, reg::RegQueryValueExW, 0, 1, 2, 3, 4, 5),
            "RegSetValueExW" => call!(6, reg::RegSetValueExW, 0, 1, 2, 3, 4, 5),
            "RegDeleteValueW" => call!(2, reg::RegDeleteValueW, 0, 1),
            "RegGetValueA" => call!(7, reg::RegGetValueA, 0, 1, 2, 3, 4, 5, 6),
            "RegGetValueW" => call!(7, reg::RegGetValueW, 0, 1, 2, 3, 4, 5, 6),
            "RegSetKeyValueA" => call!(6, reg::SHSetValueA, 0, 1, 2, 3, 4, 5),
            "RegSetKeyValueW" => call!(6, reg::SHSetValueW, 0, 1, 2, 3, 4, 5),
            "RegDeleteKeyValueA" => call!(3, reg::SHDeleteValueA, 0, 1, 2),
            "RegDeleteKeyValueW" => call!(3, reg::SHDeleteValueW, 0, 1, 2),
            "RegDeleteTreeA" => call!(2, reg::RegDeleteTreeA, 0, 1),
            "RegDeleteTreeW" => call!(2, reg::RegDeleteTreeW, 0, 1),
            "RegDeleteKeyExW" => call!(4, reg::RegDeleteKeyExW, 0, 1, 2, 3),
            "RegDeleteKeyExA" => call!(4, reg::RegDeleteKeyExA, 0, 1, 2, 3),
            "RegDeleteKeyW" => call!(2, reg::RegDeleteKeyW, 0, 1),
            "RegDeleteKeyA" => call!(2, reg::RegDeleteKeyA, 0, 1),
            "RegFlushKey" => call!(1, reg::RegFlushKey, 0),
            "RegOpenCurrentUser" => {
                if a[1] == 0 {
                    (2, 87)
                } else {
                    let mut key = 0usize;
                    let status = unsafe { reg::RegOpenCurrentUser(a[0], &mut key) };
                    unsafe { (a[1] as *mut u32).write_unaligned(key as u32) };
                    (2, status as u32)
                }
            }
            "RegCloseKey" => call!(1, reg::RegCloseKey, 0),
            "RegNotifyChangeKeyValue" => call!(5, reg::RegNotifyChangeKeyValue, 0, 1, 2, 3, 4),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("shell32.dll") {
        match import.name.as_str() {
            "SHGetSpecialFolderPathW" => return Some(call!(4, mead_winapi::shell32::SHGetSpecialFolderPathW, 0, 1, 2, 3)),
            "SHGetSpecialFolderPathA" => return Some(call!(4, mead_winapi::shell32::SHGetSpecialFolderPathA, 0, 1, 2, 3)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetNameFromIDList" {
        let path = unsafe { mead_winapi::shell32::item_path(a[0] as *const u16) };
        return Some((3, unsafe { shell_name32(allocations, path.as_deref(), a[1], a[2]) }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHAddToRecentDocs" {
        if a[0] == 5 && a[1] != 0 {
            let pidl = unsafe { (a[1] as *const u32).read_unaligned() };
            if pidl != 0 {
                unsafe { mead_winapi::shell32::SHAddToRecentDocs(1, pidl as *const u8) };
            }
        } else {
            unsafe { mead_winapi::shell32::SHAddToRecentDocs(a[0], a[1] as *const u8) };
        }
        return Some((2, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") || dll.eq_ignore_ascii_case("shfolder.dll") {
        match import.name.as_str() {
            "SHGetFolderPathA" => return Some(call!(5, mead_winapi::shell32::SHGetFolderPathA, 0, 1, 2, 3, 4)),
            "SHGetFolderPathAndSubDirA" => return Some(call!(6, mead_winapi::shell32::SHGetFolderPathAndSubDirA, 0, 1, 2, 3, 4, 5)),
            "SHGetFolderPathAndSubDirW" => return Some(call!(6, mead_winapi::shell32::SHGetFolderPathAndSubDirW, 0, 1, 2, 3, 4, 5)),
            _ => {}
        }
    }
    if (dll.eq_ignore_ascii_case("shell32.dll") || dll.eq_ignore_ascii_case("shfolder.dll"))
        && import.name == "SHGetFolderPathW"
    {
        return Some(call!(
            5,
            mead_winapi::shell32::SHGetFolderPathW,
            0,
            1,
            2,
            3,
            4
        ));
    }
    if dll.eq_ignore_ascii_case("shell32.dll")
        && matches!(import.name.as_str(), "SHGetKnownFolderPath" | "SHGetKnownFolderIDList"
            | "SHGetSpecialFolderLocation" | "SHGetFolderLocation")
    {
        use mead_winapi::shell32 as shell;
        let count = match import.name.as_str() {
            "SHGetSpecialFolderLocation" => 3,
            "SHGetFolderLocation" => 5,
            _ => 4,
        };
        let output = a[count as usize - 1] as *mut u32;
        if output.is_null() {
            return Some((count, 0x8007_0057));
        }
        unsafe { output.write_unaligned(0) };
        let token = a[2] as i32 as isize as usize;
        let units = match import.name.as_str() {
            "SHGetSpecialFolderLocation" => shell::folder_location_units(a[0] as usize, a[1] as i32, 0, 0).map_err(|code| code as u32),
            "SHGetFolderLocation" => shell::folder_location_units(a[0] as usize, a[1] as i32, token, a[3]).map_err(|code| code as u32),
            _ => {
                if a[0] == 0 {
                    return Some((count, 0x8007_0057));
                }
                let id = unsafe { (a[0] as *const [u8; 16]).read_unaligned() };
                shell::known_folder_path(id, a[1], token).and_then(|path| {
                    let units: Vec<_> = path.encode_utf16().collect();
                    if import.name == "SHGetKnownFolderIDList" {
                        shell::filesystem_item_units(&units).ok_or(0x8007_000e)
                    } else {
                        let mut units = units;
                        units.push(0);
                        Ok(units)
                    }
                })
            }
        };
        let units = match units {
            Ok(units) => units,
            Err(code) => return Some((count, code)),
        };
        let address = low_allocate(allocations, units.len() * 2);
        if address == 0 {
            return Some((count, 0x8007_000e));
        }
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
            output.write_unaligned(address);
        }
        return Some((count, 0));
    }
    if dll.eq_ignore_ascii_case("shcore.dll") {
        match import.name.as_str() {
            "PathIsNetworkPathA" => return Some(call!(1, f::PathIsNetworkPathA, 0)),
            "PathBuildRootW" => return Some(call!(2, f::PathBuildRootW, 0, 1)),
            "PathBuildRootA" => return Some(call!(2, f::PathBuildRootA, 0, 1)),
            "IsNetDrive" => return Some(call!(1, f::IsNetDrive, 0)),
            _ => {}
        }
    }
    if import.name == "PathIsNetworkPathW"
        && ["shlwapi.dll", "shcore.dll", "api-ms-win-shcore-path-l1-1-0.dll"]
            .iter().any(|name| dll.eq_ignore_ascii_case(name))
    {
        return Some(call!(1, f::PathIsNetworkPathW, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") {
        use mead_winapi::shell32 as shell;
        match import.name.as_str() {
            "IsNetDrive" => return Some(call!(1, f::IsNetDrive, 0)),
            "ILCreateFromPathA" | "ILCreateFromPathW" | "ILCreateFromPath" | "SHILCreateFromPath" | "SHParseDisplayName" => {
                return Some(unsafe { filesystem_pidl32(&import.name, a, allocations) });
            }
            "ILFindLastID" => return Some(call!(1, shell::ILFindLastID, 0)),
            "ILGetNext" => return Some(call!(1, shell::ILGetNext, 0)),
            "ILRemoveLastID" => return Some(call!(1, shell::ILRemoveLastID, 0)),
            "ILClone" | "ILCloneFirst" | "ILCombine" => {
                let combine = import.name == "ILCombine";
                let right = if combine { a[1] } else { 0 };
                let address = unsafe { copy_pidl32(allocations, a[0], right, import.name == "ILCloneFirst") };
                return Some((if combine { 2 } else { 1 }, address));
            }
            "ILAppendID" => {
                let Some(bytes) = (unsafe { shell::append_id_bytes(a[0] as *const u16, a[1] as *const u16, a[2] != 0) }) else {
                    return Some((3, 0));
                };
                let address = low_allocate(allocations, bytes.len());
                if address != 0 {
                    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
                    allocations.lock().unwrap().remove(&a[0]);
                }
                return Some((3, address));
            }
            "ILFree" => {
                allocations.lock().unwrap().remove(&a[0]);
                return Some((1, 0));
            }
            "ILIsEqual" => return Some(call!(2, shell::ILIsEqual, 0, 1)),
            "ILIsParent" => return Some(call!(3, shell::ILIsParent, 0, 1, 2)),
            "ILFindChild" => return Some(call!(2, shell::ILFindChild, 0, 1)),
            "ILGetSize" => return Some(call!(1, shell::ILGetSize, 0)),
            _ => {}
        }
    }
    if matches!(import.name.as_str(), "PathCchSkipRoot" | "PathCchStripToRoot" | "PathCchIsRoot"
        | "PathCchAddBackslash" | "PathCchAddBackslashEx" | "PathCchRemoveBackslash" | "PathCchRemoveBackslashEx"
        | "PathCchFindExtension" | "PathCchAddExtension" | "PathCchRemoveExtension" | "PathCchRenameExtension"
        | "PathCchStripPrefix" | "PathCchRemoveFileSpec" | "PathIsUNCEx"
        | "PathCchCombine" | "PathCchAppend" | "PathCchCanonicalize"
        | "PathCchCombineEx" | "PathCchAppendEx" | "PathCchCanonicalizeEx"
        | "PathAllocCanonicalize" | "PathAllocCombine")
        && (dll.eq_ignore_ascii_case("kernelbase.dll")
            || module_token(dll).checked_sub(MODULE_TOKEN)
                .and_then(|index| MODULES.get(index as usize)) == Some(&"pathcch.dll"))
    {
        match import.name.as_str() {
            "PathIsUNCEx" => {
                let server = unsafe { f::unc_server_pointer(a[0] as *const u16) };
                if a[1] != 0 {
                    unsafe { (a[1] as *mut u32).write_unaligned(server.map_or(0, |ptr| ptr as u32)) };
                }
                return Some((2, u32::from(server.is_some())));
            }
            "PathAllocCanonicalize" | "PathAllocCombine" => {
                let combine = import.name == "PathAllocCombine";
                let flags = if combine { 2 } else { 1 };
                let output = a[flags + 1] as *mut u32;
                let count = flags as u32 + 2;
                if output.is_null() {
                    return Some((count, 0x8007_0057));
                }
                let more = combine.then_some(a[1] as *const u16);
                let result = unsafe {
                    f::path_alloc(a[0] as *const u16, more, a[flags], |size| low_allocate(allocations, size) as usize)
                };
                let (address, status) = match result {
                    Ok(address) => (address as u32, 0),
                    Err(error) => (0, error as u32),
                };
                unsafe { output.write_unaligned(address) };
                return Some((count, status));
            }
            "PathCchCombineEx" => return Some(call!(5, f::PathCchCombineEx, 0, 1, 2, 3, 4)),
            "PathCchAppendEx" => return Some(call!(4, f::PathCchAppendEx, 0, 1, 2, 3)),
            "PathCchCanonicalizeEx" => return Some(call!(4, f::PathCchCanonicalizeEx, 0, 1, 2, 3)),
            "PathCchCombine" => return Some(call!(4, f::PathCchCombine, 0, 1, 2, 3)),
            "PathCchAppend" => return Some(call!(3, f::PathCchAppend, 0, 1, 2)),
            "PathCchCanonicalize" => return Some(call!(3, f::PathCchCanonicalize, 0, 1, 2)),
            "PathCchStripPrefix" => return Some(call!(2, f::PathCchStripPrefix, 0, 1)),
            "PathCchRemoveFileSpec" => return Some(call!(2, f::PathCchRemoveFileSpec, 0, 1)),
            "PathCchAddExtension" => return Some(call!(3, f::PathCchAddExtension, 0, 1, 2)),
            "PathCchRemoveExtension" => return Some(call!(2, f::PathCchRemoveExtension, 0, 1)),
            "PathCchRenameExtension" => return Some(call!(3, f::PathCchRenameExtension, 0, 1, 2)),
            "PathCchFindExtension" => {
                if a[2] == 0 {
                    return Some((3, 0x8007_0057));
                }
                let extension = unsafe { f::pathcch_find_extension(a[0] as *const u16, a[1] as usize) };
                unsafe { (a[2] as *mut u32).write_unaligned(extension.map_or(0, |ptr| ptr as u32)) };
                return Some((3, if extension.is_some() { 0 } else { 0x8007_0057 }));
            }
            "PathCchAddBackslash" => return Some(call!(2, f::PathCchAddBackslash, 0, 1)),
            "PathCchRemoveBackslash" => return Some(call!(2, f::PathCchRemoveBackslash, 0, 1)),
            "PathCchAddBackslashEx" | "PathCchRemoveBackslashEx" => {
                let mut end = ptr::null_mut();
                let mut remaining = 0;
                let end_out = if a[2] == 0 { ptr::null_mut() } else { &mut end };
                let remaining_out = if a[3] == 0 { ptr::null_mut() } else { &mut remaining };
                let function = if import.name == "PathCchAddBackslashEx" {
                    f::PathCchAddBackslashEx
                } else {
                    f::PathCchRemoveBackslashEx
                };
                let status = unsafe { function(a[0] as *mut u16, a[1] as usize, end_out, remaining_out) };
                if a[2] != 0 {
                    unsafe { (a[2] as *mut u32).write_unaligned(end as u32) };
                }
                if a[3] != 0 {
                    unsafe { (a[3] as *mut u32).write_unaligned(remaining as u32) };
                }
                return Some((4, status as u32));
            }
            _ => {}
        }
        if import.name == "PathCchIsRoot" {
            return Some(call!(1, f::PathCchIsRoot, 0));
        }
        if import.name == "PathCchStripToRoot" {
            return Some(call!(2, f::PathCchStripToRoot, 0, 1));
        }
        if a[1] == 0 {
            return Some((2, 0x8007_0057));
        }
        let root = unsafe { f::pathcch_skip_root(a[0] as *const u16) };
        unsafe { (a[1] as *mut u32).write_unaligned(root.map_or(0, |ptr| ptr as u32)) };
        return Some((2, if root.is_some() { 0 } else { 0x8007_0057 }));
    }
    if dll.eq_ignore_ascii_case("shlwapi.dll") || dll.eq_ignore_ascii_case("kernelbase.dll") {
        match import.name.as_str() {
            "StrCpyNXA" => return Some(call!(3, f::StrCpyNXA, 0, 1, 2)),
            "StrCpyNXW" => return Some(call!(3, f::StrCpyNXW, 0, 1, 2)),
            "StrCpyNW" => return Some(call!(3, f::StrCpyNW, 0, 1, 2)),
            "StrCatW" => return Some(call!(2, f::StrCatW, 0, 1)),
            "StrCpyW" => return Some(call!(2, f::StrCpyW, 0, 1)),
            "StrNCatA" => return Some(call!(3, f::StrNCatA, 0, 1, 2)),
            "StrNCatW" => return Some(call!(3, f::StrNCatW, 0, 1, 2)),
            "StrFormatByteSizeA" => return Some(call!(3, f::StrFormatByteSizeA, 0, 1, 2)),
            "StrFormatByteSize64A" | "StrFormatByteSizeW" | "StrFormatByteSizeEx" => {
                let bytes = (u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64;
                return Some(unsafe {
                    match import.name.as_str() {
                        "StrFormatByteSize64A" => (4, f::StrFormatByteSize64A(bytes, a[2] as *mut u8, a[3]) as u32),
                        "StrFormatByteSizeW" => (4, f::StrFormatByteSizeW(bytes, a[2] as *mut u16, a[3]) as u32),
                        _ => (5, f::StrFormatByteSizeEx(bytes, a[2], a[3] as *mut u16, a[4]) as u32),
                    }
                });
            }
            "StrFromTimeIntervalA" => return Some(call!(4, f::StrFromTimeIntervalA, 0, 1, 2, 3)),
            "StrFromTimeIntervalW" => return Some(call!(4, f::StrFromTimeIntervalW, 0, 1, 2, 3)),
            "StrFormatKBSizeA" | "StrFormatKBSizeW" => {
                let bytes = (u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64;
                let output = unsafe {
                    if import.name == "StrFormatKBSizeW" {
                        f::StrFormatKBSizeW(bytes, a[2] as *mut u16, a[3]) as u32
                    } else {
                        f::StrFormatKBSizeA(bytes, a[2] as *mut u8, a[3]) as u32
                    }
                };
                return Some((4, output));
            }
            "StrCatBuffA" => return Some(call!(3, f::StrCatBuffA, 0, 1, 2)),
            "StrCatBuffW" => return Some(call!(3, f::StrCatBuffW, 0, 1, 2)),
            "StrCatChainW" => return Some(call!(4, f::StrCatChainW, 0, 1, 2, 3)),
            "SHTruncateString" => return Some(call!(2, f::SHTruncateString, 0, 1)),
            "StrTrimA" => return Some(call!(2, f::StrTrimA, 0, 1)),
            "StrTrimW" => return Some(call!(2, f::StrTrimW, 0, 1)),
            "StrSpnA" => return Some(call!(2, f::StrSpnA, 0, 1)),
            "StrSpnW" => return Some(call!(2, f::StrSpnW, 0, 1)),
            "StrCSpnA" => return Some(call!(2, f::StrCSpnA, 0, 1)),
            "StrCSpnW" => return Some(call!(2, f::StrCSpnW, 0, 1)),
            "StrCSpnIA" => return Some(call!(2, f::StrCSpnIA, 0, 1)),
            "StrCSpnIW" => return Some(call!(2, f::StrCSpnIW, 0, 1)),
            "StrPBrkA" => return Some(call!(2, f::StrPBrkA, 0, 1)),
            "StrPBrkW" => return Some(call!(2, f::StrPBrkW, 0, 1)),
            "StrRStrIA" => return Some(call!(3, f::StrRStrIA, 0, 1, 2)),
            "StrRStrIW" => return Some(call!(3, f::StrRStrIW, 0, 1, 2)),
            "StrRChrA" => return Some(call!(3, f::StrRChrA, 0, 1, 2)),
            "StrRChrIA" => return Some(call!(3, f::StrRChrIA, 0, 1, 2)),
            "StrRChrW" => return Some(call!(3, f::StrRChrW, 0, 1, 2)),
            "StrRChrIW" => return Some(call!(3, f::StrRChrIW, 0, 1, 2)),
            "StrChrA" => return Some(call!(2, f::StrChrA, 0, 1)),
            "StrChrIA" => return Some(call!(2, f::StrChrIA, 0, 1)),
            "StrChrW" => return Some(call!(2, f::StrChrW, 0, 1)),
            "StrChrIW" => return Some(call!(2, f::StrChrIW, 0, 1)),
            "StrChrNW" => return Some(call!(3, f::StrChrNW, 0, 1, 2)),
            "StrChrNIW" => return Some(call!(3, f::StrChrNIW, 0, 1, 2)),
            "StrStrA" => return Some(call!(2, f::StrStrA, 0, 1)),
            "StrStrIA" => return Some(call!(2, f::StrStrIA, 0, 1)),
            "StrStrW" => return Some(call!(2, f::StrStrW, 0, 1)),
            "StrStrIW" => return Some(call!(2, f::StrStrIW, 0, 1)),
            "StrStrNW" => return Some(call!(3, f::StrStrNW, 0, 1, 2)),
            "StrStrNIW" => return Some(call!(3, f::StrStrNIW, 0, 1, 2)),
            "StrCmpNA" | "StrCmpNCA" => return Some(call!(3, f::StrCmpNA, 0, 1, 2)),
            "StrCmpNW" | "StrCmpNCW" => return Some(call!(3, f::StrCmpNW, 0, 1, 2)),
            "StrCmpNIA" | "StrCmpNICA" => return Some(call!(3, f::StrCmpNIA, 0, 1, 2)),
            "StrCmpNIW" | "StrCmpNICW" => return Some(call!(3, f::StrCmpNIW, 0, 1, 2)),
            "StrCmpCA" => return Some(call!(2, f::StrCmpCA, 0, 1)),
            "StrCmpCW" => return Some(call!(2, f::StrCmpCW, 0, 1)),
            "StrCmpICA" => return Some(call!(2, f::StrCmpICA, 0, 1)),
            "StrCmpICW" => return Some(call!(2, f::StrCmpICW, 0, 1)),
            "StrCmpW" => return Some(call!(2, f::StrCmpW, 0, 1)),
            "StrCmpIW" => return Some(call!(2, f::StrCmpIW, 0, 1)),
            "ChrCmpIA" => return Some(call!(2, f::ChrCmpIA, 0, 1)),
            "ChrCmpIW" => return Some(call!(2, f::ChrCmpIW, 0, 1)),
            "StrDupA" | "StrDupW" => {
                let address = unsafe {
                    f::duplicate_local_shell_string(a[0] as *const u8, import.name == "StrDupW", |bytes| {
                        low_allocate(allocations, bytes) as usize
                    })
                };
                return Some((1, address as u32));
            }
            "StrIsIntlEqualA" => return Some(call!(4, f::StrIsIntlEqualA, 0, 1, 2, 3)),
            "StrIsIntlEqualW" => return Some(call!(4, f::StrIsIntlEqualW, 0, 1, 2, 3)),
            "StrCmpLogicalW" => return Some(call!(2, f::StrCmpLogicalW, 0, 1)),
            "PathIsUNCServerA" => return Some(call!(1, f::PathIsUNCServerA, 0)),
            "PathIsUNCServerW" => return Some(call!(1, f::PathIsUNCServerW, 0)),
            "PathIsUNCServerShareA" => return Some(call!(1, f::PathIsUNCServerShareA, 0)),
            "PathIsUNCServerShareW" => return Some(call!(1, f::PathIsUNCServerShareW, 0)),
            "PathStripToRootA" => return Some(call!(1, f::PathStripToRootA, 0)),
            "PathStripToRootW" => return Some(call!(1, f::PathStripToRootW, 0)),
            "PathCanonicalizeA" => return Some(call!(2, f::PathCanonicalizeA, 0, 1)),
            "PathCanonicalizeW" => return Some(call!(2, f::PathCanonicalizeW, 0, 1)),
            "PathCombineA" => return Some(call!(3, f::PathCombineA, 0, 1, 2)),
            "PathCombineW" => return Some(call!(3, f::PathCombineW, 0, 1, 2)),
            "PathAppendA" => return Some(call!(2, f::PathAppendA, 0, 1)),
            "PathAppendW" => return Some(call!(2, f::PathAppendW, 0, 1)),
            "PathGetArgsA" => return Some(call!(1, f::PathGetArgsA, 0)),
            "PathGetArgsW" => return Some(call!(1, f::PathGetArgsW, 0)),
            "PathRemoveArgsA" => {
                unsafe { f::PathRemoveArgsA(a[0] as *mut u8) };
                return Some((1, 0));
            }
            "PathRemoveArgsW" => {
                unsafe { f::PathRemoveArgsW(a[0] as *mut u16) };
                return Some((1, 0));
            }
            "PathQuoteSpacesA" => return Some(call!(1, f::PathQuoteSpacesA, 0)),
            "PathQuoteSpacesW" => return Some(call!(1, f::PathQuoteSpacesW, 0)),
            "PathRemoveBlanksA" => {
                unsafe { f::PathRemoveBlanksA(a[0] as *mut u8) };
                return Some((1, 0));
            }
            "PathRemoveBlanksW" => {
                unsafe { f::PathRemoveBlanksW(a[0] as *mut u16) };
                return Some((1, 0));
            }
            "PathParseIconLocationA" => return Some(call!(1, f::PathParseIconLocationA, 0)),
            "PathParseIconLocationW" => return Some(call!(1, f::PathParseIconLocationW, 0)),
            "PathUnquoteSpacesA" => {
                unsafe { f::PathUnquoteSpacesA(a[0] as *mut u8) };
                return Some((1, 0));
            }
            "PathUnquoteSpacesW" => {
                unsafe { f::PathUnquoteSpacesW(a[0] as *mut u16) };
                return Some((1, 0));
            }
            "PathFindNextComponentA" => return Some(call!(1, f::PathFindNextComponentA, 0)),
            "PathFindNextComponentW" => return Some(call!(1, f::PathFindNextComponentW, 0)),
            "PathBuildRootA" => return Some(call!(2, f::PathBuildRootA, 0, 1)),
            "PathBuildRootW" => return Some(call!(2, f::PathBuildRootW, 0, 1)),
            "PathSkipLeadingSlashesA" => return Some(call!(1, f::PathSkipLeadingSlashesA, 0)),
            "PathRelativePathToA" => return Some(call!(5, f::PathRelativePathToA, 0, 1, 2, 3, 4)),
            "PathRelativePathToW" => return Some(call!(5, f::PathRelativePathToW, 0, 1, 2, 3, 4)),
            "PathCommonPrefixA" => return Some(call!(3, f::PathCommonPrefixA, 0, 1, 2)),
            "PathCommonPrefixW" => return Some(call!(3, f::PathCommonPrefixW, 0, 1, 2)),
            "PathIsPrefixA" => return Some(call!(2, f::PathIsPrefixA, 0, 1)),
            "PathIsPrefixW" => return Some(call!(2, f::PathIsPrefixW, 0, 1)),
            "PathIsSameRootA" => return Some(call!(2, f::PathIsSameRootA, 0, 1)),
            "PathIsSameRootW" => return Some(call!(2, f::PathIsSameRootW, 0, 1)),
            "PathGetCharTypeA" => return Some(call!(1, f::PathGetCharTypeA, 0)),
            "PathGetCharTypeW" => return Some(call!(1, f::PathGetCharTypeW, 0)),
            "PathIsValidCharA" => return Some(call!(2, f::PathIsValidCharA, 0, 1)),
            "PathIsValidCharW" => return Some(call!(2, f::PathIsValidCharW, 0, 1)),
            "PathGetDriveNumberA" => return Some(call!(1, f::PathGetDriveNumberA, 0)),
            "PathGetDriveNumberW" => return Some(call!(1, f::PathGetDriveNumberW, 0)),
            "PathUndecorateA" => {
                unsafe { f::PathUndecorateA(a[0] as *mut u8) };
                return Some((1, 0));
            }
            "PathUndecorateW" => {
                unsafe { f::PathUndecorateW(a[0] as *mut u16) };
                return Some((1, 0));
            }
            "PathFindSuffixArrayA" | "PathFindSuffixArrayW" => {
                if a[1] == 0 {
                    return Some((3, 0));
                }
                let entries = a[1] as *const u32;
                let result = unsafe {
                    let read = |i| entries.add(i).read_unaligned();
                    if import.name == "PathFindSuffixArrayW" {
                        f::find_shell_suffix(a[0] as *const u16, a[2] as i32, |i| read(i) as *const u16) as u32
                    } else {
                        f::find_shell_suffix(a[0] as *const u8, a[2] as i32, |i| read(i) as *const u8) as u32
                    }
                };
                return Some((3, result));
            }
            "PathIsContentTypeA" => return Some(call!(2, f::PathIsContentTypeA, 0, 1)),
            "PathIsContentTypeW" => return Some(call!(2, f::PathIsContentTypeW, 0, 1)),
            "PathSetDlgItemPathA" => {
                unsafe { f::PathSetDlgItemPathA(a[0] as usize, a[1] as i32, a[2] as *const u8) };
                return Some((3, 0));
            }
            "PathSetDlgItemPathW" => {
                unsafe { f::PathSetDlgItemPathW(a[0] as usize, a[1] as i32, a[2] as *const u16) };
                return Some((3, 0));
            }
            "PathCompactPathA" => return Some(call!(3, f::PathCompactPathA, 0, 1, 2)),
            "PathCompactPathW" => return Some(call!(3, f::PathCompactPathW, 0, 1, 2)),
            "PathCompactPathExA" => return Some(call!(4, f::PathCompactPathExA, 0, 1, 2, 3)),
            "PathCompactPathExW" => return Some(call!(4, f::PathCompactPathExW, 0, 1, 2, 3)),
            "PathFindExtensionA" => return Some(call!(1, f::PathFindExtensionA, 0)),
            "PathFindExtensionW" => return Some(call!(1, f::PathFindExtensionW, 0)),
            "PathRemoveExtensionA" => {
                unsafe { f::PathRemoveExtensionA(a[0] as *mut u8) };
                return Some((1, 0));
            }
            "PathRemoveExtensionW" => {
                unsafe { f::PathRemoveExtensionW(a[0] as *mut u16) };
                return Some((1, 0));
            }
            "PathRenameExtensionA" => return Some(call!(2, f::PathRenameExtensionA, 0, 1)),
            "PathRenameExtensionW" => return Some(call!(2, f::PathRenameExtensionW, 0, 1)),
            "PathAddExtensionA" => return Some(call!(2, f::PathAddExtensionA, 0, 1)),
            "PathAddExtensionW" => return Some(call!(2, f::PathAddExtensionW, 0, 1)),
            "PathFindFileNameA" => return Some(call!(1, f::PathFindFileNameA, 0)),
            "PathFindFileNameW" => return Some(call!(1, f::PathFindFileNameW, 0)),
            "PathStripPathA" | "PathStripPathW" => {
                if import.name.ends_with('A') {
                    unsafe { f::PathStripPathA(a[0] as *mut u8) };
                } else {
                    unsafe { f::PathStripPathW(a[0] as *mut u16) };
                }
                return Some((1, 0));
            }
            "PathIsRelativeA" => return Some(call!(1, f::PathIsRelativeA, 0)),
            "PathIsRelativeW" => return Some(call!(1, f::PathIsRelativeW, 0)),
            "PathFileExistsA" => return Some(call!(1, f::PathFileExistsA, 0)),
            "PathFileExistsW" => return Some(call!(1, f::PathFileExistsW, 0)),
            "PathMakePrettyA" => return Some(call!(1, f::PathMakePrettyA, 0)),
            "PathMakePrettyW" => return Some(call!(1, f::PathMakePrettyW, 0)),
            "PathIsLFNFileSpecA" => return Some(call!(1, f::PathIsLFNFileSpecA, 0)),
            "PathIsLFNFileSpecW" => return Some(call!(1, f::PathIsLFNFileSpecW, 0)),
            "PathIsFileSpecA" => return Some(call!(1, f::PathIsFileSpecA, 0)),
            "PathIsFileSpecW" => return Some(call!(1, f::PathIsFileSpecW, 0)),
            "PathIsDirectoryA" => return Some(call!(1, f::PathIsDirectoryA, 0)),
            "PathIsDirectoryEmptyA" => return Some(call!(1, f::PathIsDirectoryEmptyA, 0)),
            "PathIsDirectoryEmptyW" => return Some(call!(1, f::PathIsDirectoryEmptyW, 0)),
            "PathFileExistsAndAttributesA" => return Some(call!(2, f::PathFileExistsAndAttributesA, 0, 1)),
            "PathFileExistsAndAttributesW" => return Some(call!(2, f::PathFileExistsAndAttributesW, 0, 1)),
            "PathMakeSystemFolderA" => return Some(call!(1, f::PathMakeSystemFolderA, 0)),
            "PathMakeSystemFolderW" => return Some(call!(1, f::PathMakeSystemFolderW, 0)),
            "PathUnmakeSystemFolderA" => return Some(call!(1, f::PathUnmakeSystemFolderA, 0)),
            "PathUnmakeSystemFolderW" => return Some(call!(1, f::PathUnmakeSystemFolderW, 0)),
            "PathIsSystemFolderA" => return Some(call!(2, f::PathIsSystemFolderA, 0, 1)),
            "PathIsSystemFolderW" => return Some(call!(2, f::PathIsSystemFolderW, 0, 1)),
            "PathIsNetworkPathA" => return Some(call!(1, f::PathIsNetworkPathA, 0)),
            "PathIsDirectoryW" => return Some(call!(1, f::PathIsDirectoryW, 0)),
            "PathMatchSpecExA" => return Some(call!(3, f::PathMatchSpecExA, 0, 1, 2)),
            "PathMatchSpecExW" => return Some(call!(3, f::PathMatchSpecExW, 0, 1, 2)),
            "PathFileExistsDefExtA" => return Some(call!(2, f::PathFileExistsDefExtA, 0, 1)),
            "PathFileExistsDefExtW" => return Some(call!(2, f::PathFileExistsDefExtW, 0, 1)),
            "PathFindOnPathA" | "PathFindOnPathW" | "PathFindOnPathExA" | "PathFindOnPathExW" => {
                let extended = import.name.contains("Ex");
                let extensions = if extended { a[2] } else { 0 };
                let entries = a[1] as *const u32;
                let read = |index| if entries.is_null() { 0 } else { unsafe { entries.add(index).read_unaligned() } };
                let status = unsafe {
                    if import.name.ends_with('W') {
                        f::find_on_shell_path_wide(a[0] as *mut u16, |i| read(i) as *const u16, extensions)
                    } else {
                        f::find_on_shell_path_ansi(a[0] as *mut u8, |i| read(i) as *const u8, extensions)
                    }
                };
                return Some((if extended { 3 } else { 2 }, status as u32));
            }
            "PathSearchAndQualifyA" => return Some(call!(3, f::PathSearchAndQualifyA, 0, 1, 2)),
            "PathSearchAndQualifyW" => return Some(call!(3, f::PathSearchAndQualifyW, 0, 1, 2)),
            "PathMatchSpecA" => return Some(call!(2, f::PathMatchSpecA, 0, 1)),
            "PathMatchSpecW" => return Some(call!(2, f::PathMatchSpecW, 0, 1)),
            "PathAddBackslashA" => return Some(call!(1, f::PathAddBackslashA, 0)),
            "PathAddBackslashW" => return Some(call!(1, f::PathAddBackslashW, 0)),
            "PathRemoveBackslashA" => return Some(call!(1, f::PathRemoveBackslashA, 0)),
            "PathRemoveBackslashW" => return Some(call!(1, f::PathRemoveBackslashW, 0)),
            "PathIsUNCA" => return Some(call!(1, f::PathIsUNCA, 0)),
            "PathIsUNCW" => return Some(call!(1, f::PathIsUNCW, 0)),
            "PathIsRootA" => return Some(call!(1, f::PathIsRootA, 0)),
            "PathIsRootW" => return Some(call!(1, f::PathIsRootW, 0)),
            "PathRemoveFileSpecA" => return Some(call!(1, f::PathRemoveFileSpecA, 0)),
            "PathRemoveFileSpecW" => return Some(call!(1, f::PathRemoveFileSpecW, 0)),
            "PathSkipRootA" => return Some(call!(1, f::PathSkipRootA, 0)),
            "PathSkipRootW" => return Some(call!(1, f::PathSkipRootW, 0)),
            "UrlCreateFromPathA" => return Some(call!(4, f::UrlCreateFromPathA, 0, 1, 2, 3)),
            "UrlCreateFromPathW" => return Some(call!(4, f::UrlCreateFromPathW, 0, 1, 2, 3)),
            "UrlUnescapeA" => return Some(call!(4, f::UrlUnescapeA, 0, 1, 2, 3)),
            "UrlUnescapeW" => return Some(call!(4, f::UrlUnescapeW, 0, 1, 2, 3)),
            "UrlEscapeA" => return Some(call!(4, f::UrlEscapeA, 0, 1, 2, 3)),
            "UrlEscapeW" => return Some(call!(4, f::UrlEscapeW, 0, 1, 2, 3)),
            "UrlGetPartA" => return Some(call!(5, f::UrlGetPartA, 0, 1, 2, 3, 4)),
            "UrlGetPartW" => return Some(call!(5, f::UrlGetPartW, 0, 1, 2, 3, 4)),
            "UrlApplySchemeA" => return Some(call!(4, f::UrlApplySchemeA, 0, 1, 2, 3)),
            "UrlApplySchemeW" => return Some(call!(4, f::UrlApplySchemeW, 0, 1, 2, 3)),
            "UrlCompareA" => return Some(call!(3, f::UrlCompareA, 0, 1, 2)),
            "UrlCompareW" => return Some(call!(3, f::UrlCompareW, 0, 1, 2)),
            "HashData" => return Some(call!(4, f::url_hash::HashData, 0, 1, 2, 3)),
            "UrlHashA" => return Some(call!(3, f::url_hash::UrlHashA, 0, 1, 2)),
            "UrlHashW" => return Some(call!(3, f::url_hash::UrlHashW, 0, 1, 2)),
            "PathIsURLA" => return Some(call!(1, f::PathIsURLA, 0)),
            "PathIsURLW" => return Some(call!(1, f::PathIsURLW, 0)),
            "UrlIsA" => return Some(call!(2, f::UrlIsA, 0, 1)),
            "UrlIsW" => return Some(call!(2, f::UrlIsW, 0, 1)),
            "UrlIsOpaqueA" => return Some(call!(1, f::UrlIsOpaqueA, 0)),
            "UrlIsOpaqueW" => return Some(call!(1, f::UrlIsOpaqueW, 0)),
            "UrlIsNoHistoryA" => return Some(call!(1, f::UrlIsNoHistoryA, 0)),
            "UrlIsNoHistoryW" => return Some(call!(1, f::UrlIsNoHistoryW, 0)),
            "UrlGetLocationA" => return Some(call!(1, f::UrlGetLocationA, 0)),
            "UrlGetLocationW" => return Some(call!(1, f::UrlGetLocationW, 0)),
            "ParseURLA" | "ParseURLW" => return Some((2, unsafe {
                f::parse_url_x86(a[0], a[1] as *mut u32, import.name.ends_with('W'))
            } as u32)),
            "PathCreateFromUrlA" => return Some(call!(4, f::PathCreateFromUrlA, 0, 1, 2, 3)),
            "PathCreateFromUrlW" => return Some(call!(4, f::PathCreateFromUrlW, 0, 1, 2, 3)),
            "PathCreateFromUrlAlloc" => {
                const INVALID: u32 = 0x8007_0057;
                let out = a[1] as *mut u32;
                if out.is_null() {
                    return Some((3, INVALID));
                }
                unsafe { out.write_unaligned(0) };
                let Some(path) = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }
                    .and_then(|url| f::path_from_file_url(&url)) else {
                    return Some((3, INVALID));
                };
                let units: Vec<_> = path.encode_utf16().chain([0]).collect();
                let address = low_allocate(allocations, std::mem::size_of_val(units.as_slice()));
                if address == 0 {
                    return Some((3, 0x8007_000e)); // E_OUTOFMEMORY
                }
                unsafe {
                    (address as *mut u16).copy_from_nonoverlapping(units.as_ptr(), units.len());
                    out.write_unaligned(address);
                }
                return Some((3, 0));
            }
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("shlwapi.dll") && import.name == "SHAutoComplete" {
        // Accept shell completion setup for an edit window. The Linux
        // control currently keeps its ordinary text entry behavior.
        let mut class = [0u16; 16];
        let length = unsafe {
            mead_winapi::user32::GetClassNameW(a[0] as usize, class.as_mut_ptr(), class.len() as i32)
        };
        let valid = length > 0 && String::from_utf16_lossy(&class[..length as usize])
            .eq_ignore_ascii_case("Edit");
        return Some((2, if valid { 0 } else { 0x8007_0057 }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "CommandLineToArgvW" {
        return Some((2, unsafe { command_line_to_argv(allocations, a[0], a[1]) }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") {
        match import.name.as_str() {
            "QueryFullProcessImageNameWStub" => return Some((4, unsafe {
                k::QueryFullProcessImageNameW(
                    x86_handle(a[0]), a[1], a[2] as *mut u16, a[3] as *mut u32,
                ) as u32
            })),
            "FindFirstStreamWStub" => return Some(call!(4, f::FindFirstStreamW, 0, 1, 2, 3)),
            "FindNextStreamWStub" => return Some(call!(2, f::FindNextStreamW, 0, 1)),
            "MessageBeepStub" => return Some(call!(1, mead_winapi::shell32::MessageBeepStub, 0)),
            "LookupAccountSidWStub" => return Some(call!(7, mead_winapi::advapi32::LookupAccountSidW, 0, 1, 2, 3, 4, 5, 6)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("shell32.dll")
        && matches!(import.name.as_str(), "DragQueryFileA" | "DragQueryFileW")
    {
        let allocations = allocations.lock().unwrap();
        let result = allocations.get(&a[0]).map_or(0, |allocation| unsafe {
            let block = std::slice::from_raw_parts(a[0] as *const u8, allocation.requested);
            if import.name == "DragQueryFileA" {
                mead_winapi::shell32::query_drop_file_a(block, a[1], a[2] as *mut u8, a[3])
            } else {
                mead_winapi::shell32::query_drop_file_w(block, a[1], a[2] as *mut u16, a[3])
            }
        });
        return Some((4, result));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "DragQueryPoint" {
        let allocations = allocations.lock().unwrap();
        let result = allocations.get(&a[0])
            .filter(|allocation| allocation.requested >= 20)
            .map_or(0, |_| unsafe {
                let header = &*(a[0] as *const [u8; 20]);
                mead_winapi::shell32::query_drop_point(header, a[1] as *mut i32) as u32
            });
        return Some((2, result));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "DragAcceptFiles" {
        mead_winapi::shell32::DragAcceptFiles(a[0] as usize, a[1] as i32);
        return Some((2, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "DragFinish" {
        allocations.lock().unwrap().remove(&a[0]);
        return Some((1, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "ShellExecuteExW" {
        return Some((1, unsafe { shell_execute32(a[0]) }));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "ShellExecuteW" {
        return Some(call!(6, mead_winapi::shell32::ShellExecuteW, 0, 1, 2, 3, 4, 5));
    }
    if (dll.eq_ignore_ascii_case("ext-ms-win-cmd-util-l1-1-0.dll")
        || dll.eq_ignore_ascii_case("cmdext.dll"))
        && import.name == "ShellExecuteWorker"
    {
        let mut process = 0;
        let process_out = if a[5] == 0 { ptr::null_mut() } else { &mut process };
        let result = unsafe {
            mead_winapi::shell32::ShellExecuteWorker(
                a[0], a[1] as *const u16, a[2] as *const u16, a[3] as *const u16, a[4] as i32,
                process_out, a[6] as *mut u32,
            )
        };
        if result != 0 {
            unsafe { (a[5] as *mut u32).write_unaligned(process as u32) };
        }
        return Some((7, result as u32));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "ShellAboutW" {
        return Some(call!(4, mead_winapi::shell32::ShellAboutW, 0, 1, 2, 3));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") {
        use mead_winapi::shell32::change_notify as shell;
        match import.name.as_str() {
            "SHChangeNotify" => {
                unsafe { shell::SHChangeNotify(a[0] as i32, a[1], a[2] as *const u8, a[3] as *const u8) };
                return Some((4, 0));
            }
            "SHChangeNotifyRegister" | "NTSHChangeNotifyRegister" => return Some((6, unsafe {
                let sources = a[1] | if import.name == "NTSHChangeNotifyRegister" { 0x8000 } else { 0 };
                shell::register(a[0] as usize, sources as i32, a[2] as i32, a[3], a[4] as i32, a[5] as *const u8, true)
            })),
            "SHChangeNotifyDeregister" => return Some(call!(1, shell::SHChangeNotifyDeregister, 0)),
            "SHChangeNotification_Lock" => {
                let Some((lock, table, event)) = shell::lock(a[0] as usize, a[1]) else { return Some((4, 0)) };
                unsafe {
                    if a[2] != 0 { (a[2] as *mut u32).write_unaligned(table as u32); }
                    if a[3] != 0 { (a[3] as *mut i32).write_unaligned(event); }
                }
                return Some((4, lock as u32));
            }
            "SHChangeNotification_Unlock" => return Some(call!(1, shell::SHChangeNotification_Unlock, 0)),
            _ => {}
        }
    }
    if import.name == "DoSHChangeNotify" && (dll.eq_ignore_ascii_case("cmdext.dll")
        || dll.eq_ignore_ascii_case("ext-ms-win-cmd-util-l1-1-0.dll"))
    {
        unsafe { mead_winapi::shell32::DoSHChangeNotify(a[0] as i32, a[1], a[2] as *const u8, a[3] as *const u8) };
        return Some((4, 0));
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHGetFileInfoW" && a[4] == 0 {
        let exists = unsafe { f::GetFileAttributesW(a[0] as *const u16) } != u32::MAX;
        return Some((5, u32::from(exists)));
    }
    if dll.eq_ignore_ascii_case("imm32.dll") {
        return Some(match import.name.as_str() {
            "ImmCreateContext" => call!(0, mead_winapi::user32::imm::ImmCreateContext),
            "ImmDestroyContext" => call!(1, mead_winapi::user32::imm::ImmDestroyContext, 0),
            "ImmGetContext" => call!(1, mead_winapi::user32::imm::ImmGetContext, 0),
            "ImmReleaseContext" => call!(2, mead_winapi::user32::imm::ImmReleaseContext, 0, 1),
            "ImmAssociateContext" => call!(2, mead_winapi::user32::imm::ImmAssociateContext, 0, 1),
            "ImmAssociateContextEx" => call!(3, mead_winapi::user32::imm::ImmAssociateContextEx, 0, 1, 2),
            "ImmGetOpenStatus" => call!(1, mead_winapi::user32::imm::ImmGetOpenStatus, 0),
            "ImmSetOpenStatus" => call!(2, mead_winapi::user32::imm::ImmSetOpenStatus, 0, 1),
            "ImmGetConversionStatus" => call!(3, mead_winapi::user32::imm::ImmGetConversionStatus, 0, 1, 2),
            "ImmSetConversionStatus" => call!(3, mead_winapi::user32::imm::ImmSetConversionStatus, 0, 1, 2),
            "ImmGetCompositionWindow" => call!(2, mead_winapi::user32::imm::ImmGetCompositionWindow, 0, 1),
            "ImmSetCompositionWindow" => call!(2, mead_winapi::user32::imm::ImmSetCompositionWindow, 0, 1),
            "ImmGetCandidateWindow" => call!(3, mead_winapi::user32::imm::ImmGetCandidateWindow, 0, 1, 2),
            "ImmSetCandidateWindow" => call!(2, mead_winapi::user32::imm::ImmSetCandidateWindow, 0, 1),
            "ImmGetStatusWindowPos" => call!(2, mead_winapi::user32::imm::ImmGetStatusWindowPos, 0, 1),
            "ImmSetStatusWindowPos" => call!(2, mead_winapi::user32::imm::ImmSetStatusWindowPos, 0, 1),
            "ImmGetCompositionFontA" => call!(2, mead_winapi::user32::imm::ImmGetCompositionFontA, 0, 1),
            "ImmSetCompositionFontA" => call!(2, mead_winapi::user32::imm::ImmSetCompositionFontA, 0, 1),
            "ImmGetCompositionFontW" => call!(2, mead_winapi::user32::imm::ImmGetCompositionFontW, 0, 1),
            "ImmSetCompositionFontW" => call!(2, mead_winapi::user32::imm::ImmSetCompositionFontW, 0, 1),
            "ImmIsIME" => call!(1, mead_winapi::user32::imm::ImmIsIME, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("uxtheme.dll") {
        return Some(match import.name.as_str() {
            "BufferedPaintInit" => (0, mead_winapi::user32::BufferedPaintInit() as u32),
            "BufferedPaintUnInit" => (0, mead_winapi::user32::BufferedPaintUnInit() as u32),
            "BeginBufferedPaint" => call!(5, mead_winapi::user32::begin_buffered_paint32, 0, 1, 2, 3, 4),
            "EndBufferedPaint" => call!(2, mead_winapi::user32::EndBufferedPaint, 0, 1),
            "GetBufferedPaintBits" => call!(3, mead_winapi::user32::get_buffered_paint_bits32, 0, 1, 2),
            "BufferedPaintClear" => call!(2, mead_winapi::user32::BufferedPaintClear, 0, 1),
            "BufferedPaintSetAlpha" => call!(3, mead_winapi::user32::BufferedPaintSetAlpha, 0, 1, 2),
            "GetBufferedPaintDC" => call!(1, mead_winapi::user32::GetBufferedPaintDC, 0),
            "GetBufferedPaintTargetDC" => call!(1, mead_winapi::user32::GetBufferedPaintTargetDC, 0),
            "GetBufferedPaintTargetRect" => call!(2, mead_winapi::user32::GetBufferedPaintTargetRect, 0, 1),
            "BeginBufferedAnimation" => call!(8, mead_winapi::user32::begin_buffered_animation32, 0, 1, 2, 3, 4, 5, 6, 7),
            "EndBufferedAnimation" => call!(2, mead_winapi::user32::EndBufferedAnimation, 0, 1),
            "BufferedPaintRenderAnimation" => call!(2, mead_winapi::user32::BufferedPaintRenderAnimation, 0, 1),
            "BufferedPaintStopAllAnimations" => call!(1, mead_winapi::user32::BufferedPaintStopAllAnimations, 0),
            "OpenThemeDataForDpi" => (3, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("dwmapi.dll") {
        return Some(match import.name.as_str() {
            "DwmIsCompositionEnabled" if a[0] != 0 => {
                unsafe { (a[0] as *mut u32).write_unaligned(0) };
                (1, 0)
            }
            "DwmSetWindowAttribute" | "DwmGetWindowAttribute" => (4, 0x8026_3001),
            "DwmExtendFrameIntoClientArea" => (2, 0x8026_3001),
            "DwmDefWindowProc" => (5, 0),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("msi.dll") {
        if let Some(result) = msi::record(&import.name, a) { return Some(result); }
        let code = match import.name.as_str() {
            "MsiQueryProductStateA" if a[0] != 0 => {
                unsafe { CStr::from_ptr(a[0] as *const std::ffi::c_char) }
                    .to_string_lossy()
                    .into_owned()
            }
            "MsiQueryProductStateW" if a[0] != 0 => {
                unsafe { mead_rt::wide_to_string(a[0] as *const u16) }.unwrap_or_default()
            }
            "MsiQueryProductStateA" | "MsiQueryProductStateW" => return Some((1, (-2i32) as u32)),
            _ => return None,
        };
        let valid = code.len() == 38
            && code.is_ascii()
            && code.starts_with('{')
            && code.ends_with('}')
            && code[1..37].split('-').map(str::len).eq([8, 4, 4, 4, 12])
            && code[1..37]
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit());
        if !valid {
            return Some((1, (-2i32) as u32)); // INSTALLSTATE_INVALIDARG
        }
        let registered = ["HKLM", "HKCU"].into_iter().any(|hive| {
            let key = format!(r"{hive}\Software\Microsoft\Windows\CurrentVersion\Uninstall\{code}");
            mead_winapi::advapi32::installer_registry_string(&key, "DisplayName")
                .ok()
                .flatten()
                .is_some()
        });
        return Some((1, if registered { 5 } else { (-1i32) as u32 }));
    }
    if dll.eq_ignore_ascii_case("version.dll") {
        use mead_winapi::version;
        return Some(match import.name.as_str() {
            "GetFileVersionInfoSizeW" | "GetFileVersionInfoW" => {
                let query = import.name == "GetFileVersionInfoSizeW";
                let count = if query { 2 } else { 4 };
                if query && a[1] != 0 {
                    unsafe { (a[1] as *mut u32).write_unaligned(0) };
                }
                let value = unsafe { mead_rt::wide_to_string(a[0] as *const u16) }
                    .and_then(|path| f::host_path(&path).ok())
                    .and_then(|path| std::fs::read(path).ok())
                    .and_then(|bytes| {
                        let image = Image::parse(&bytes).ok()?;
                        let resource = image.resources()?.find_data_by_id_path(&[mead_pe::RT_VERSION])?;
                        Some(resource.bytes.to_vec())
                    });
                let Some(value) = value else {
                    mead_rt::set_guest_last_error(1812);
                    return Some((count, 0));
                };
                if query {
                    (2, value.len() as u32)
                } else if a[3] != 0 && (a[2] as usize) >= value.len() {
                    unsafe { ptr::copy_nonoverlapping(value.as_ptr(), a[3] as *mut u8, value.len()) };
                    (4, 1)
                } else {
                    mead_rt::set_guest_last_error(122);
                    (4, 0)
                }
            }
            "VerQueryValueW" if a[2] != 0 => {
                let mut value = ptr::null_mut();
                let result = unsafe {
                    version::VerQueryValueW(
                        a[0] as *const u8,
                        a[1] as *const u16,
                        &mut value,
                        a[3] as *mut u32,
                    )
                };
                unsafe { (a[2] as *mut u32).write_unaligned(value as usize as u32) };
                (4, result as u32)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("wtsapi32.dll") {
        use mead_winapi::wtsapi32 as wts;
        return Some(match import.name.as_str() {
            "WTSRegisterSessionNotification" => (2, wts::WTSRegisterSessionNotification(a[0] as usize, a[1]) as u32),
            "WTSUnRegisterSessionNotification" => (1, wts::WTSUnRegisterSessionNotification(a[0] as usize) as u32),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("oleaut32.dll") {
        let cy = |index: usize| (u64::from(a[index]) | (u64::from(a[index + 1]) << 32)) as i64;
        return Some(match import.name.as_str() {
            "VarCyFromBool" => (2, mead_winapi::ole::VarCyFromBool(a[0] as i16, a[1] as *mut i64) as u32),
            "VarBoolFromCy" => (3, mead_winapi::ole::VarBoolFromCy((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, a[2] as *mut i16) as u32),
            "VarBstrFromCy" if a[4] != 0 => {
                let value = (u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64;
                let units: Vec<_> = mead_winapi::ole::currency_text(value).encode_utf16().collect();
                let string = unsafe { allocate_bstr(allocations, 0, units.len() as u32) };
                unsafe {
                    (a[4] as *mut u32).write_unaligned(string);
                    if string != 0 {
                        ptr::copy_nonoverlapping(units.as_ptr(), string as *mut u16, units.len());
                    }
                }
                (5, if string == 0 { 0x8007_000e } else { 0 })
            }
            "VarBstrFromCy" => (5, 0x8007_0057),
            "VarCyAdd" => (5, mead_winapi::ole::VarCyAdd((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, (u64::from(a[2]) | (u64::from(a[3]) << 32)) as i64, a[4] as *mut i64) as u32),
            "VarCyMul" => (5, mead_winapi::ole::VarCyMul((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, (u64::from(a[2]) | (u64::from(a[3]) << 32)) as i64, a[4] as *mut i64) as u32),
            "VarCySub" => (5, mead_winapi::ole::VarCySub((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, (u64::from(a[2]) | (u64::from(a[3]) << 32)) as i64, a[4] as *mut i64) as u32),
            "VarCyAbs" => (3, mead_winapi::ole::VarCyAbs((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, a[2] as *mut i64) as u32),
            "VarCyNeg" => (3, mead_winapi::ole::VarCyNeg((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, a[2] as *mut i64) as u32),
            "VarCyMulI4" => (4, mead_winapi::ole::VarCyMulI4(cy(0), a[2] as i32, a[3] as *mut i64) as u32),
            "VarCyMulI8" => (5, mead_winapi::ole::VarCyMulI8(cy(0), cy(2), a[4] as *mut i64) as u32),
            "VarCyFix" => (3, mead_winapi::ole::VarCyFix(cy(0), a[2] as *mut i64) as u32),
            "VarCyInt" => (3, mead_winapi::ole::VarCyInt(cy(0), a[2] as *mut i64) as u32),
            "VarCyRound" => (4, mead_winapi::ole::VarCyRound(cy(0), a[2] as i32, a[3] as *mut i64) as u32),
            "VarCyCmp" => (4, mead_winapi::ole::VarCyCmp(cy(0), cy(2)) as u32),
            "VarCyCmpR8" => (4, mead_winapi::ole::VarCyCmpR8(cy(0), f64::from_bits(cy(2) as u64)) as u32),
            "VarI2FromCy" => (3, mead_winapi::ole::VarI2FromCy(cy(0), a[2] as *mut i16) as u32),
            "VarR4FromCy" => (3, mead_winapi::ole::VarR4FromCy(cy(0), a[2] as *mut f32) as u32),
            "VarCyFromI2" => (2, mead_winapi::ole::VarCyFromI2(a[0] as i16, a[1] as *mut i64) as u32),
            "VarCyFromR4" => (2, mead_winapi::ole::VarCyFromR4(f32::from_bits(a[0]), a[1] as *mut i64) as u32),
            "VarCyFromUI1" => (2, mead_winapi::ole::VarCyFromUI1(a[0] as u8, a[1] as *mut i64) as u32),
            "VarUI1FromCy" => (3, mead_winapi::ole::VarUI1FromCy(cy(0), a[2] as *mut u8) as u32),
            "VarCyFromI1" => (2, mead_winapi::ole::VarCyFromI1(a[0] as i8, a[1] as *mut i64) as u32),
            "VarI1FromCy" => (3, mead_winapi::ole::VarI1FromCy(cy(0), a[2] as *mut i8) as u32),
            "VarCyFromUI2" => (2, mead_winapi::ole::VarCyFromUI2(a[0] as u16, a[1] as *mut i64) as u32),
            "VarUI2FromCy" => (3, mead_winapi::ole::VarUI2FromCy(cy(0), a[2] as *mut u16) as u32),
            "VarCyFromUI4" => (2, mead_winapi::ole::VarCyFromUI4(a[0] as u32, a[1] as *mut i64) as u32),
            "VarUI4FromCy" => (3, mead_winapi::ole::VarUI4FromCy(cy(0), a[2] as *mut u32) as u32),
            "VarCyFromI8" => (3, mead_winapi::ole::VarCyFromI8(cy(0), a[2] as *mut i64) as u32),
            "VarI8FromCy" => (3, mead_winapi::ole::VarI8FromCy(cy(0), a[2] as *mut i64) as u32),
            "VarCyFromUI8" => (3, mead_winapi::ole::VarCyFromUI8(cy(0) as u64, a[2] as *mut i64) as u32),
            "VarUI8FromCy" => (3, mead_winapi::ole::VarUI8FromCy(cy(0), a[2] as *mut u64) as u32),
            "VarR8FromDate" => (3, mead_winapi::ole::VarR8FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut f64) as u32),
            "VarDateFromR8" => (3, mead_winapi::ole::VarDateFromR8(f64::from_bits(cy(0) as u64), a[2] as *mut f64) as u32),
            "VarDateFromCy" => (3, mead_winapi::ole::VarR8FromCy(cy(0), a[2] as *mut f64) as u32),
            "VarCyFromDate" => (3, mead_winapi::ole::VarCyFromR8(f64::from_bits(cy(0) as u64), a[2] as *mut i64) as u32),
            "VarCyFromI4" => (2, mead_winapi::ole::VarCyFromI4(a[0] as i32, a[1] as *mut i64) as u32),
            "VarCyFromR8" => (3, mead_winapi::ole::VarCyFromR8(f64::from_bits(u64::from(a[0]) | (u64::from(a[1]) << 32)), a[2] as *mut i64) as u32),
            "VarI4FromCy" => (3, mead_winapi::ole::VarI4FromCy((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, a[2] as *mut i32) as u32),
            "VarR8FromCy" => (3, mead_winapi::ole::VarR8FromCy((u64::from(a[0]) | (u64::from(a[1]) << 32)) as i64, a[2] as *mut f64) as u32),
            "VarCyFromStr" => (4, unsafe { mead_winapi::ole::VarCyFromStr(a[0] as *const u16, a[1], a[2], a[3] as *mut i64) } as u32),
            "VarI4FromR8" => (3, mead_winapi::ole::VarI4FromR8(f64::from_bits(u64::from(a[0]) | (u64::from(a[1]) << 32)), a[2] as *mut i32) as u32),
            "VarI4FromBool" => (2, mead_winapi::ole::VarI4FromBool(a[0] as i16, a[1] as *mut i32) as u32),
            "VarR8FromI4" => (2, mead_winapi::ole::VarR8FromI4(a[0] as i32, a[1] as *mut f64) as u32),
            "VarR8FromBool" => (2, mead_winapi::ole::VarR8FromBool(a[0] as i16, a[1] as *mut f64) as u32),
            "VarBoolFromI4" => (2, mead_winapi::ole::VarBoolFromI4(a[0] as i32, a[1] as *mut i16) as u32),
            "VarDateFromUI1" => (2, mead_winapi::ole::VarDateFromUI1(a[0] as u8, a[1] as *mut f64) as u32),
            "VarDateFromI2" => (2, mead_winapi::ole::VarDateFromI2(a[0] as i16, a[1] as *mut f64) as u32),
            "VarDateFromI4" => (2, mead_winapi::ole::VarDateFromI4(a[0] as i32, a[1] as *mut f64) as u32),
            "VarDateFromR4" => (2, mead_winapi::ole::VarDateFromR4(f32::from_bits(a[0]), a[1] as *mut f64) as u32),
            "VarDateFromI1" => (2, mead_winapi::ole::VarDateFromI1(a[0] as i8, a[1] as *mut f64) as u32),
            "VarDateFromUI2" => (2, mead_winapi::ole::VarDateFromUI2(a[0] as u16, a[1] as *mut f64) as u32),
            "VarDateFromUI4" => (2, mead_winapi::ole::VarDateFromUI4(a[0] as u32, a[1] as *mut f64) as u32),
            "VarDateFromI8" => (3, mead_winapi::ole::VarDateFromI8(cy(0), a[2] as *mut f64) as u32),
            "VarDateFromUI8" => (3, mead_winapi::ole::VarDateFromUI8(cy(0) as u64, a[2] as *mut f64) as u32),
            "VarI2FromDate" => (3, mead_winapi::ole::VarI2FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut i16) as u32),
            "VarI4FromDate" => (3, mead_winapi::ole::VarI4FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut i32) as u32),
            "VarR4FromDate" => (3, mead_winapi::ole::VarR4FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut f32) as u32),
            "VarUI1FromDate" => (3, mead_winapi::ole::VarUI1FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut u8) as u32),
            "VarI1FromDate" => (3, mead_winapi::ole::VarI1FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut i8) as u32),
            "VarUI2FromDate" => (3, mead_winapi::ole::VarUI2FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut u16) as u32),
            "VarUI4FromDate" => (3, mead_winapi::ole::VarUI4FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut u32) as u32),
            "VarI8FromDate" => (3, mead_winapi::ole::VarI8FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut i64) as u32),
            "VarUI8FromDate" => (3, mead_winapi::ole::VarUI8FromDate(f64::from_bits(cy(0) as u64), a[2] as *mut u64) as u32),
            "VarDateFromBool" => (2, mead_winapi::ole::VarDateFromBool(a[0] as i16, a[1] as *mut f64) as u32),
            "VarBoolFromR8" | "VarBoolFromDate" => (3, mead_winapi::ole::VarBoolFromR8(f64::from_bits(u64::from(a[0]) | (u64::from(a[1]) << 32)), a[2] as *mut i16) as u32),
            "SysAllocString" => (1, if a[0] == 0 { 0 } else {
                unsafe { allocate_bstr(allocations, a[0], k::lstrlenW(a[0] as *const u16) as u32) }
            }),
            "SysAllocStringLen" => (2, unsafe { allocate_bstr(allocations, a[0], a[1]) }),
            "SysFreeString" => {
                free_bstr(allocations, a[0]);
                (1, 0)
            }
            "VarDateFromUdate" => call!(3, mead_winapi::ole::automation_date::VarDateFromUdate, 0, 1, 2),
            "VarDateFromUdateEx" => call!(4, mead_winapi::ole::automation_date::VarDateFromUdateEx, 0, 1, 2, 3),
            "VarUdateFromDate" => {
                let value = f64::from_bits(u64::from(a[0]) | (u64::from(a[1]) << 32));
                (4, unsafe { mead_winapi::ole::automation_date::VarUdateFromDate(value, a[2], a[3] as *mut u16) } as u32)
            }
            "SystemTimeToVariantTime" => call!(2, mead_winapi::ole::automation_date::SystemTimeToVariantTime, 0, 1),
            "DosDateTimeToVariantTime" => call!(3, mead_winapi::ole::automation_date::DosDateTimeToVariantTime, 0, 1, 2),
            "VariantTimeToSystemTime" | "VariantTimeToDosDateTime" => {
                use mead_winapi::ole::automation_date as date;
                let value = f64::from_bits(u64::from(a[0]) | (u64::from(a[1]) << 32));
                if import.name == "VariantTimeToSystemTime" {
                    (3, unsafe { date::VariantTimeToSystemTime(value, a[2] as *mut u16) } as u32)
                } else {
                    (4, unsafe { date::VariantTimeToDosDateTime(value, a[2] as *mut u16, a[3] as *mut u16) } as u32)
                }
            }
            "SafeArrayRedim" => (2, unsafe { safearray::redim(allocations, a[0], a[1]) }),
            "SafeArrayCopyData" => (2, unsafe { safearray::copy_data(allocations, a[0], a[1]) }),
            "VectorFromBstr" => (2, unsafe { safearray::vector_from_bstr(allocations, a[0], a[1]) }),
            "BstrFromVector" => (2, unsafe { safearray::bstr_from_vector(allocations, a[0], a[1]) }),
            "VarBstrCat" => (3, unsafe { concatenate_guest_bstr(allocations, a[0], a[1], a[2]) }),
            "VarBstrCmp" => call!(4, mead_winapi::ole::VarBstrCmp, 0, 1, 2, 3),
            "SysAllocStringByteLen" => (2, unsafe { allocate_bstr_bytes(allocations, a[0], a[1]) }),
            "SysStringLen" | "SysStringByteLen" => {
                let bytes = if a[0] == 0 { 0 } else {
                    unsafe { ((a[0] - 4) as *const u32).read_unaligned() }
                };
                (1, if import.name == "SysStringLen" { bytes / 2 } else { bytes })
            }
            "SysReAllocString" | "SysReAllocStringLen" => {
                let explicit = import.name == "SysReAllocStringLen";
                let argc = if explicit { 3 } else { 2 };
                let success = if a[0] == 0 {
                    false
                } else {
                    let target = a[0] as *mut u32;
                    let clear = !explicit && a[1] == 0;
                    let units = if explicit { a[2] } else if clear { 0 } else {
                        unsafe { k::lstrlenW(a[1] as *const u16) as u32 }
                    };
                    let value = if clear { 0 } else { unsafe { allocate_bstr(allocations, a[1], units) } };
                    if clear || value != 0 {
                        let previous = unsafe { target.read_unaligned() };
                        unsafe { target.write_unaligned(value) };
                        free_bstr(allocations, previous);
                        true
                    } else {
                        false
                    }
                };
                (argc, u32::from(success))
            }
            "VariantInit" if a[0] != 0 => {
                unsafe { (a[0] as *mut u16).write_unaligned(0) };
                (1, 0)
            }
            "VariantClear" => (1, unsafe { clear_guest_automation_variant(allocations, a[0]) }),
            "VariantCopy" => (2, unsafe { copy_guest_automation_variant(allocations, a[0], a[1]) }),
            name if name.starts_with("SafeArray") => return unsafe { safearray::dispatch(name, a, allocations) },
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("propsys.dll") {
        return Some(match import.name.as_str() {
            "InitPropVariantFromStringVector" => (3, unsafe {
                init_guest_variant_strings(allocations, a[0], a[1], a[2])
            }),
            "PropVariantToBoolean" => (2, unsafe {
                mead_winapi::ole::propvariant_to_boolean(a[0] as *const u8, a[1] as *mut i32, true) as u32
            }),
            "PropVariantToDouble" => (2, unsafe {
                mead_winapi::ole::propvariant_to_double(a[0] as *const u8, a[1] as *mut f64, true) as u32
            }),
            "PropVariantToBooleanWithDefault" => (2, unsafe {
                mead_winapi::ole::propvariant_boolean_with_default(a[0] as *const u8, a[1] as i32, true) as u32
            }),
            "PropVariantToInt16" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut i16, true) as u32
            }),
            "PropVariantToInt32" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut i32, true) as u32
            }),
            "PropVariantToInt64" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut i64, true) as u32
            }),
            "PropVariantToUInt16" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut u16, true) as u32
            }),
            "PropVariantToUInt32" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut u32, true) as u32
            }),
            "PropVariantToUInt64" => (2, unsafe {
                mead_winapi::ole::propvariant_to_integer(a[0] as *const u8, a[1] as *mut u64, true) as u32
            }),
            "PropVariantToInt16WithDefault" => (2, unsafe {
                mead_winapi::ole::propvariant_integer_with_default(a[0] as *const u8, a[1] as i16, true) as u32
            }),
            "PropVariantToInt32WithDefault" => (2, unsafe {
                mead_winapi::ole::propvariant_integer_with_default(a[0] as *const u8, a[1] as i32, true) as u32
            }),
            "PropVariantToUInt16WithDefault" => (2, unsafe {
                mead_winapi::ole::propvariant_integer_with_default(a[0] as *const u8, a[1] as u16, true) as u32
            }),
            "PropVariantToUInt32WithDefault" => (2, unsafe {
                mead_winapi::ole::propvariant_integer_with_default(a[0] as *const u8, a[1] as u32, true) as u32
            }),
            "PropVariantToString" => (3, unsafe { mead_winapi::ole::propvariant_to_string(a[0] as *const u8, a[1] as *mut u16, a[2], true) as u32 }),
            "PropVariantToStringWithDefault" | "VariantToStringWithDefault" => {
                let borrowed = unsafe {
                    mead_winapi::ole::variant_borrowed_string(
                        a[0] as *const u8, a[1] as usize, true,
                        import.name == "PropVariantToStringWithDefault",
                    )
                };
                (2, borrowed.map_or_else(empty_x86_variant_string, |value| value as u32))
            }
            "PropVariantToFileTime" => call!(3, mead_winapi::ole::PropVariantToFileTime, 0, 1, 2),
            "InitPropVariantFromFileTime" | "InitVariantFromFileTime" => (2, unsafe {
                mead_winapi::ole::init_filetime_variant(
                    a[0] as *const u64, a[1] as *mut u8, true,
                    import.name == "InitPropVariantFromFileTime",
                ) as u32
            }),
            "PropVariantToGUID" | "VariantToGUID" => (2, unsafe {
                mead_winapi::ole::variant_to_guid(
                    a[0] as *const u8, a[1] as *mut [u8; 16], true,
                    import.name == "PropVariantToGUID",
                ) as u32
            }),
            "InitPropVariantFromCLSID" => (2, unsafe {
                init_guest_clsid_variant(allocations, a[0], a[1])
            }),
            "InitPropVariantFromFileTimeVector" => (3, unsafe {
                init_guest_plain_vector(allocations, a[0], a[1], a[2], 0x1040, 8)
            }),
            "PropVariantGetFileTimeElem" => (3, unsafe {
                mead_winapi::ole::propvariant_get_filetime_elem(a[0] as *const u8, a[1], a[2] as *mut u64, true) as u32
            }),
            "PropVariantToFileTimeVector" => (4, unsafe {
                mead_winapi::ole::propvariant_to_filetime_vector(
                    a[0] as *const u8, a[1] as *mut u64, a[2], a[3] as *mut u32, true,
                ) as u32
            }),
            "PropVariantToFileTimeVectorAlloc" => (3, unsafe {
                mead_winapi::ole::propvariant_to_filetime_vector_alloc(
                    a[0] as *const u8, a[1] as *mut u8, a[2] as *mut u32, true,
                    |bytes| low_allocate(allocations, bytes) as usize,
                ) as u32
            }),
            "PropVariantGetElementCount" | "VariantGetElementCount" => (1, unsafe {
                mead_winapi::ole::variant_element_count(
                    a[0] as *const u8, true, import.name == "PropVariantGetElementCount",
                )
            }),
            "InitPropVariantFromBuffer" => (3, unsafe {
                init_guest_plain_vector(allocations, a[0], a[1], a[2], 0x1011, 1)
            }),
            "InitVariantFromBuffer" => (3, unsafe {
                safearray::init_variant_from_buffer(allocations, a[0], a[1], a[2])
            }),
            "PropVariantToBuffer" => (3, unsafe {
                mead_winapi::ole::propvariant_to_buffer(a[0] as *const u8, a[1] as *mut u8, a[2], true) as u32
            }),
            "VariantToBuffer" => (3, unsafe {
                mead_winapi::ole::variant_to_buffer(a[0] as *const u8, a[1] as *mut u8, a[2], true) as u32
            }),
            "InitPropVariantFromGUIDAsBuffer" => (2, unsafe {
                init_guest_plain_vector(allocations, a[0], 16, a[1], 0x1011, 1)
            }),
            "InitPropVariantFromGUIDAsString" | "InitVariantFromGUIDAsString" => (2, unsafe {
                init_guest_guid_string(
                    allocations, a[0], a[1], import.name == "InitPropVariantFromGUIDAsString",
                )
            }),
            "PropVariantToStringAlloc" => {
                let out = a[1] as *mut u32;
                if out.is_null() {
                    return Some((2, 0x8007_0057));
                }
                unsafe { out.write_unaligned(0) };
                let units = match unsafe { mead_winapi::ole::propvariant_text(a[0] as *const u8, true) } {
                    Ok(units) => units,
                    Err(status) => return Some((2, status as u32)),
                };
                let buffer = low_allocate(allocations, (units.len() + 1) * 2);
                if buffer == 0 {
                    return Some((2, 0x8007_000e));
                }
                unsafe {
                    ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len());
                    (buffer as *mut u16).add(units.len()).write(0);
                    out.write_unaligned(buffer);
                }
                (2, 0)
            }
            "PropVariantToStringVectorAlloc" => (3, unsafe {
                propvariant_string_vector(allocations, a[0], a[1], a[2])
            }),
            "PSFormatForDisplay" => (5, unsafe {
                mead_winapi::ole::property_display_into(
                    a[0] as *const u8, a[1] as *const u8, a[2], a[3] as *mut u16, a[4], true,
                ) as u32
            }),
            "PSFormatForDisplayAlloc" => {
                let out = a[3] as *mut u32;
                if out.is_null() {
                    return Some((4, 0x8000_4003));
                }
                unsafe { out.write_unaligned(0) };
                let units = match unsafe {
                    mead_winapi::ole::property_display_text(a[0] as *const u8, a[1] as *const u8, a[2], true)
                } {
                    Ok(units) => units,
                    Err(status) => return Some((4, status as u32)),
                };
                let buffer = low_allocate(allocations, (units.len() + 1) * 2);
                if buffer == 0 {
                    return Some((4, 0x8007_000e));
                }
                unsafe {
                    ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len());
                    (buffer as *mut u16).add(units.len()).write(0);
                    out.write_unaligned(buffer);
                }
                (4, 0)
            }
            "PSPropertyKeyFromString" => call!(2, mead_winapi::ole::PSPropertyKeyFromString, 0, 1),
            "PSStringFromPropertyKey" => call!(3, mead_winapi::ole::PSStringFromPropertyKey, 0, 1, 2),
            "PSRefreshPropertySchema" => (0, mead_winapi::ole::PSRefreshPropertySchema() as u32),
            "PSRegisterPropertySchema" => call!(1, mead_winapi::ole::PSRegisterPropertySchema, 0),
            "PSUnregisterPropertySchema" => call!(1, mead_winapi::ole::PSUnregisterPropertySchema, 0),
            "PSGetPropertyKeyFromName" => call!(2, mead_winapi::ole::PSGetPropertyKeyFromName, 0, 1),
            "PSGetNameFromPropertyKey" => {
                if a[1] == 0 {
                    return Some((2, 0x8007_0057));
                }
                let out = a[1] as *mut u32;
                unsafe { out.write_unaligned(0) };
                let name = match unsafe { mead_winapi::ole::canonical_property_name(a[0] as *const u8) } {
                    Ok(name) => name,
                    Err(status) => return Some((2, status as u32)),
                };
                let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
                let buffer = low_allocate(allocations, units.len() * 2);
                if buffer == 0 {
                    return Some((2, 0x8007_000e));
                }
                unsafe {
                    ptr::copy_nonoverlapping(units.as_ptr(), buffer as *mut u16, units.len());
                    out.write_unaligned(buffer);
                }
                (2, 0)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("mpr.dll") {
        use mead_winapi::shell32;
        return Some(match import.name.as_str() {
            "WNetGetConnectionW" => call!(3, shell32::WNetGetConnectionW, 0, 1, 2),
            "WNetGetConnectionA" => call!(3, shell32::WNetGetConnectionA, 0, 1, 2),
            "WNetGetUserA" => call!(3, shell32::WNetGetUserA, 0, 1, 2),
            "WNetGetUserW" => call!(3, shell32::WNetGetUserW, 0, 1, 2),
            "WNetGetProviderNameA" => call!(3, shell32::WNetGetProviderNameA, 0, 1, 2),
            "WNetGetProviderNameW" => call!(3, shell32::WNetGetProviderNameW, 0, 1, 2),
            "WNetGetNetworkInformationA" | "WNetGetNetworkInformationW" => (2, unsafe {
                shell32::network_provider_information(
                    a[0] as *const u8, a[1] as *mut u8, import.name.ends_with('W'), 4,
                )
            }),
            "WNetGetUniversalNameA" | "WNetGetUniversalNameW" => (4, unsafe {
                shell32::network_universal_name(
                    a[0] as *const u8, a[1], a[2] as *mut u8, a[3] as *mut u32,
                    import.name.ends_with('W'), 4,
                )
            }),
            "WNetCancelConnection2W" => call!(3, shell32::WNetCancelConnection2W, 0, 1, 2),
            "WNetCancelConnection2A" => call!(3, shell32::WNetCancelConnection2A, 0, 1, 2),
            "WNetAddConnectionA" => call!(3, shell32::WNetAddConnectionA, 0, 1, 2),
            "WNetAddConnectionW" => call!(3, shell32::WNetAddConnectionW, 0, 1, 2),
            "WNetCancelConnectionA" => call!(2, shell32::WNetCancelConnectionA, 0, 1),
            "WNetCancelConnectionW" => call!(2, shell32::WNetCancelConnectionW, 0, 1),
            "WNetAddConnection2A" => {
                if a[0] == 0 {
                    return Some(call!(4, shell32::WNetAddConnection2A, 0, 1, 2, 3));
                }
                let resource = a[0] as *const u32;
                let field = |index| unsafe { resource.add(index).read_unaligned() };
                (4, unsafe { shell32::add_mounted_network_drive_a(
                    field(1), field(4) as *const u8, field(5) as *const u8,
                    field(7) as *const u8, a[1] as *const u8, a[2] as *const u8, a[3],
                ) })
            }
            "WNetAddConnection2W" => {
                if a[0] == 0 {
                    return Some(call!(4, shell32::WNetAddConnection2W, 0, 1, 2, 3));
                }
                let resource = a[0] as *const u32;
                let field = |index| unsafe { resource.add(index).read_unaligned() };
                (4, unsafe { shell32::add_mounted_network_drive(
                    field(1), field(4) as *const u16, field(5) as *const u16,
                    field(7) as *const u16, a[1] as *const u16, a[2] as *const u16, a[3],
                ) })
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("shell32.dll") && import.name == "SHRegGetValueFromHKCUHKLM" {
        return Some(call!(6, mead_winapi::advapi32::SHRegGetValueFromHKCUHKLM, 0, 1, 2, 3, 4, 5));
    }
    if ["shlwapi.dll", "shcore.dll"].iter().any(|name| dll.eq_ignore_ascii_case(name))
        && import.name.starts_with("SHGlobalCounter")
    {
        return Some(match import.name.as_str() {
            "SHGlobalCounterCreate" => call!(1, mead_winapi::sync::SHGlobalCounterCreate, 0),
            "SHGlobalCounterGetValue" => call!(1, mead_winapi::sync::SHGlobalCounterGetValue, 0),
            "SHGlobalCounterIncrement" => call!(1, mead_winapi::sync::SHGlobalCounterIncrement, 0),
            "SHGlobalCounterCreateNamedA" => call!(2, mead_winapi::sync::SHGlobalCounterCreateNamedA, 0, 1),
            "SHGlobalCounterCreateNamedW" => call!(2, mead_winapi::sync::SHGlobalCounterCreateNamedW, 0, 1),
            "SHGlobalCounterDecrement" => call!(1, mead_winapi::sync::SHGlobalCounterDecrement, 0),
            _ => return None,
        });
    }
    if ["shlwapi.dll", "shcore.dll"].iter().any(|name| dll.eq_ignore_ascii_case(name)) {
        match import.name.as_str() {
            "SHAnsiToUnicode" => return Some(call!(3, f::SHAnsiToUnicode, 0, 1, 2)),
            "SHUnicodeToAnsi" => return Some(call!(3, f::SHUnicodeToAnsi, 0, 1, 2)),
            "SHAnsiToAnsi" => return Some(call!(3, f::SHAnsiToAnsi, 0, 1, 2)),
            "SHUnicodeToUnicode" => return Some(call!(3, f::SHUnicodeToUnicode, 0, 1, 2)),
            "SHRegDuplicateHKey" => return Some(call!(1, mead_winapi::advapi32::SHRegDuplicateHKey, 0)),
            "SHDeleteKeyA" => return Some(call!(2, mead_winapi::advapi32::RegDeleteTreeA, 0, 1)),
            "SHDeleteKeyW" => return Some(call!(2, mead_winapi::advapi32::RegDeleteTreeW, 0, 1)),
            "SHGetValueA" => return Some(call!(6, mead_winapi::advapi32::SHGetValueA, 0, 1, 2, 3, 4, 5)),
            "SHSetValueA" => return Some(call!(6, mead_winapi::advapi32::SHSetValueA, 0, 1, 2, 3, 4, 5)),
            "SHDeleteValueA" => return Some(call!(3, mead_winapi::advapi32::SHDeleteValueA, 0, 1, 2)),
            "SHQueryValueExA" => return Some(call!(6, mead_winapi::advapi32::SHQueryValueExA, 0, 1, 2, 3, 4, 5)),
            "SHRegGetPathA" => return Some(call!(5, mead_winapi::advapi32::SHRegGetPathA, 0, 1, 2, 3, 4)),
            "SHRegGetPathW" => return Some(call!(5, mead_winapi::advapi32::SHRegGetPathW, 0, 1, 2, 3, 4)),
            "SHRegSetPathA" => return Some(call!(5, mead_winapi::advapi32::SHRegSetPathA, 0, 1, 2, 3, 4)),
            "SHRegSetPathW" => return Some(call!(5, mead_winapi::advapi32::SHRegSetPathW, 0, 1, 2, 3, 4)),
            "PathUnExpandEnvStringsA" => return Some(call!(3, mead_winapi::storage::PathUnExpandEnvStringsA, 0, 1, 2)),
            "PathUnExpandEnvStringsW" => return Some(call!(3, mead_winapi::storage::PathUnExpandEnvStringsW, 0, 1, 2)),
            "SHRegGetIntW" => return Some(call!(3, mead_winapi::advapi32::SHRegGetIntW, 0, 1, 2)),
            "StrToIntA" => return Some(call!(1, mead_winapi::storage::StrToIntA, 0)),
            "StrToIntW" => return Some(call!(1, mead_winapi::storage::StrToIntW, 0)),
            "StrToIntExA" => return Some(call!(3, mead_winapi::storage::StrToIntExA, 0, 1, 2)),
            "StrToIntExW" => return Some(call!(3, mead_winapi::storage::StrToIntExW, 0, 1, 2)),
            "StrToInt64ExA" => return Some(call!(3, mead_winapi::storage::StrToInt64ExA, 0, 1, 2)),
            "StrToInt64ExW" => return Some(call!(3, mead_winapi::storage::StrToInt64ExW, 0, 1, 2)),
            "SHRegGetUSValueA" => return Some(call!(8, mead_winapi::advapi32::SHRegGetUSValueA, 0, 1, 2, 3, 4, 5, 6, 7)),
            "SHRegGetUSValueW" => return Some(call!(8, mead_winapi::advapi32::SHRegGetUSValueW, 0, 1, 2, 3, 4, 5, 6, 7)),
            "SHRegGetBoolUSValueA" => return Some(call!(4, mead_winapi::advapi32::SHRegGetBoolUSValueA, 0, 1, 2, 3)),
            "SHRegGetBoolUSValueW" => return Some(call!(4, mead_winapi::advapi32::SHRegGetBoolUSValueW, 0, 1, 2, 3)),
            "SHRegGetValueW" => return Some(call!(7, mead_winapi::advapi32::SHRegGetValueW, 0, 1, 2, 3, 4, 5, 6)),
            "SHRegGetValueA" => return Some(call!(7, mead_winapi::advapi32::SHRegGetValueA, 0, 1, 2, 3, 4, 5, 6)),
            "SHRegGetValueFromHKCUHKLM" => return Some(call!(6, mead_winapi::advapi32::SHRegGetValueFromHKCUHKLM, 0, 1, 2, 3, 4, 5)),
            "SHGetValueW" => return Some(call!(6, mead_winapi::advapi32::SHGetValueW, 0, 1, 2, 3, 4, 5)),
            "SHSetValueW" => return Some(call!(6, mead_winapi::advapi32::SHSetValueW, 0, 1, 2, 3, 4, 5)),
            "SHDeleteValueW" => return Some(call!(3, mead_winapi::advapi32::SHDeleteValueW, 0, 1, 2)),
            "SHQueryValueExW" => return Some(call!(6, mead_winapi::advapi32::SHQueryValueExW, 0, 1, 2, 3, 4, 5)),
            "SHCopyKeyA" => return Some(call!(4, mead_winapi::advapi32::SHCopyKeyA, 0, 1, 2, 3)),
            "SHCopyKeyW" => return Some(call!(4, mead_winapi::advapi32::SHCopyKeyW, 0, 1, 2, 3)),
            "SHDeleteEmptyKeyW" => return Some(call!(2, mead_winapi::advapi32::SHDeleteEmptyKeyW, 0, 1)),
            "SHDeleteEmptyKeyA" => return Some(call!(2, mead_winapi::advapi32::SHDeleteEmptyKeyA, 0, 1)),
            "SHUnicodeToAnsiCP" => return Some(call!(4, f::SHUnicodeToAnsiCP, 0, 1, 2, 3)),
            "SHAnsiToUnicodeCP" => return Some(call!(4, f::SHAnsiToUnicodeCP, 0, 1, 2, 3)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("ole32.dll")
        || (matches!(import.name.as_str(), "CoGetCurrentProcess" | "CoGetApartmentType" | "CoGetCurrentLogicalThreadId"
                | "CoIncrementMTAUsage" | "CoDecrementMTAUsage" | "CoGetContextToken"
                | "RoInitialize" | "RoUninitialize" | "RoGetApartmentIdentifier" | "PropVariantCopy" | "PropVariantClear"
                | "CoInitializeEx" | "CoInitializeSecurity" | "CoUninitialize" | "CoCreateGuid" | "CoFileTimeNow"
                | "CoTaskMemAlloc" | "CoTaskMemRealloc" | "CoTaskMemFree" | "StringFromGUID2"
                | "StringFromCLSID" | "StringFromIID" | "CLSIDFromString" | "IIDFromString"
                | "CLSIDFromProgID" | "CLSIDFromProgIDEx" | "ProgIDFromCLSID" | "CoGetTreatAsClass" | "CoTreatAsClass")
            && module_token(dll).checked_sub(MODULE_TOKEN)
                .and_then(|index| MODULES.get(index as usize)) == Some(&"combase.dll"))
    {
        return Some(match import.name.as_str() {
            "StringFromGUID2" => call!(3, mead_winapi::ole::StringFromGUID2, 0, 1, 2),
            "CLSIDFromString" => call!(2, mead_winapi::ole::CLSIDFromString, 0, 1),
            "IIDFromString" => call!(2, mead_winapi::ole::IIDFromString, 0, 1),
            "CoGetTreatAsClass" => call!(2, mead_winapi::ole::CoGetTreatAsClass, 0, 1),
            "CoTreatAsClass" => call!(2, mead_winapi::ole::CoTreatAsClass, 0, 1),
            "CoFileTimeNow" => call!(1, mead_winapi::ole::CoFileTimeNow, 0),
            "CoDosDateTimeToFileTime" => call!(3, k::DosDateTimeToFileTime, 0, 1, 2),
            "CoFileTimeToDosDateTime" => call!(3, k::FileTimeToDosDateTime, 0, 1, 2),
            "CoCreateGuid" => call!(1, mead_winapi::ole::CoCreateGuid, 0),
            "StringFromCLSID" | "StringFromIID" => {
                if a[1] == 0 { return Some((2, 0x8007_0057)); }
                unsafe { (a[1] as *mut u32).write_unaligned(0) };
                if a[0] == 0 { return Some((2, 0x8007_0057)); }
                let buffer = low_allocate(allocations, 39 * 2);
                if buffer == 0 { return Some((2, 0x8007_000e)); }
                unsafe {
                    mead_winapi::ole::StringFromGUID2(a[0] as *const u8, buffer as *mut u16, 39);
                    (a[1] as *mut u32).write_unaligned(buffer);
                }
                (2, 0)
            }
            "ProgIDFromCLSID" => {
                if a[1] == 0 { return Some((2, 0x8007_0057)); }
                let output = a[1] as *mut u32;
                unsafe { output.write_unaligned(0) };
                if a[0] == 0 { return Some((2, 0x8007_0057)); }
                let clsid = unsafe { (a[0] as *const [u8; 16]).read_unaligned() };
                let value = match mead_winapi::ole::prog_id_from_clsid(&clsid) {
                    Ok(value) => value,
                    Err(status) => return Some((2, status)),
                };
                let value: Vec<_> = value.encode_utf16().chain([0]).collect();
                let buffer = low_allocate(allocations, value.len() * 2);
                if buffer == 0 { return Some((2, 0x8007_000e)); }
                unsafe {
                    ptr::copy_nonoverlapping(value.as_ptr(), buffer as *mut u16, value.len());
                    output.write_unaligned(buffer);
                }
                (2, 0)
            }
            "CLSIDFromProgID" | "CLSIDFromProgIDEx" => call!(2, mead_winapi::ole::CLSIDFromProgID, 0, 1),
            "CoInitialize" => call!(1, mead_winapi::ole::CoInitialize, 0),
            "RoGetApartmentIdentifier" => call!(1, mead_winapi::ole::RoGetApartmentIdentifier, 0),
            "RoInitialize" => call!(1, mead_winapi::ole::RoInitialize, 0),
            "RoUninitialize" => {
                mead_winapi::ole::RoUninitialize();
                (0, 0)
            }
            "CoIncrementMTAUsage" => (1, unsafe {
                mead_winapi::ole::increment_mta_usage(a[0] as *mut u8, true) as u32
            }),
            "CoDecrementMTAUsage" => call!(1, mead_winapi::ole::CoDecrementMTAUsage, 0),
            "CoGetCurrentLogicalThreadId" => call!(1, mead_winapi::ole::CoGetCurrentLogicalThreadId, 0),
            "CoGetCurrentProcess" => call!(0, mead_winapi::ole::CoGetCurrentProcess),
            "CoAddRefServerProcess" => call!(0, mead_winapi::ole::CoAddRefServerProcess),
            "CoReleaseServerProcess" => call!(0, mead_winapi::ole::CoReleaseServerProcess),
            "CoGetContextToken" => (1, unsafe {
                mead_winapi::ole::get_context_token(a[0] as *mut u8, true) as u32
            }),
            "CoGetApartmentType" => call!(2, mead_winapi::ole::CoGetApartmentType, 0, 1),
            "CoInitializeEx" => call!(2, mead_winapi::ole::CoInitializeEx, 0, 1),
            "CoInitializeSecurity" => (9, mead_winapi::ole::CoInitializeSecurity(
                a[0] as *const u8, a[1] as i32, a[2] as *mut u8, a[3] as *const u8,
                a[4], a[5], a[6] as *const u8, a[7], a[8] as *const u8,
            ) as u32),
            "CoUninitialize" => {
                mead_winapi::ole::CoUninitialize();
                (0, 0)
            }
            "CoTaskMemRealloc" => (2, task_allocator::realloc(allocations, a[0], a[1])),
            "PropVariantCopy" => (2, unsafe { copy_guest_variant(allocations, a[0], a[1]) }),
            "PropVariantClear" => (1, unsafe { clear_guest_variant(allocations, a[0]) }),
            "CoTaskMemFree" => {
                allocations.lock().unwrap().remove(&a[0]);
                (1, 0)
            }
            "CoTaskMemAlloc" => (1, low_allocate(allocations, (a[0] as usize).max(1))),
            "IsEqualGUID" if a[0] != 0 && a[1] != 0 => (2, unsafe {
                u32::from(
                    (a[0] as *const [u8; 16]).read_unaligned()
                        == (a[1] as *const [u8; 16]).read_unaligned(),
                )
            }),
            "OleInitialize" => call!(1, mead_winapi::ole::OleInitialize, 0),
            "OleUninitialize" => {
                mead_winapi::ole::OleUninitialize();
                (0, 0)
            }
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("user32.dll")
        || dll.eq_ignore_ascii_case("ext-ms-win-ntuser-sysparams-ext-l1-1-1.dll")
    {
        match import.name.as_str() {
            "GetDisplayConfigBufferSizes" => return Some(call!(3, mead_winapi::user32::GetDisplayConfigBufferSizes, 0, 1, 2)),
            "QueryDisplayConfig" => return Some(call!(6, mead_winapi::user32::QueryDisplayConfig, 0, 1, 2, 3, 4, 5)),
            "DisplayConfigGetDeviceInfo" => return Some(call!(1, mead_winapi::user32::DisplayConfigGetDeviceInfo, 0)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("comdlg32.dll") {
        match import.name.as_str() {
            "FindTextA" | "FindTextW" | "ReplaceTextA" | "ReplaceTextW" => return Some((1, unsafe {
                mead_winapi::user32::find_dialog_x86(
                    a[0] as *mut u8, import.name.starts_with("Replace"), import.name.ends_with('A'),
                    |handle| {
                        let allocations = allocations.lock().unwrap();
                        let block = allocations.get(&(handle as u32)).filter(|block| block.requested != 0)?;
                        Some(std::slice::from_raw_parts(handle as *const u8, block.requested).to_vec())
                    },
                )
            } as u32)),
            "CommDlgExtendedError" => return Some(call!(0, mead_winapi::user32::CommDlgExtendedError)),
            _ => {}
        }
    }
    if dll.eq_ignore_ascii_case("user32.dll") {
        return Some(match import.name.as_str() {
            "ExitWindowsEx" => {
                // Guest tokens cannot shut down the Linux host.
                mead_rt::set_guest_last_error(1314);
                (2, 0)
            }
            "ShutdownBlockReasonCreate" => call!(2, mead_winapi::user32::ShutdownBlockReasonCreate, 0, 1),
            "ShutdownBlockReasonDestroy" => call!(1, mead_winapi::user32::ShutdownBlockReasonDestroy, 0),
            "GetDesktopWindow" => call!(0, mead_winapi::user32::GetDesktopWindow),
            "SendDlgItemMessageW" => (5, mead_winapi::user32::SendDlgItemMessageW(
                a[0] as usize, a[1] as i32, a[2], a[3] as usize, a[4] as i32 as isize
            ) as u32),
            "GetProcessWindowStation" => call!(0, mead_winapi::user32::GetProcessWindowStation),
            "GetThreadDesktop" => call!(1, mead_winapi::user32::GetThreadDesktop, 0),
            "SetThreadDesktop" => call!(1, mead_winapi::user32::SetThreadDesktop, 0),
            "SetProcessWindowStation" => call!(1, mead_winapi::user32::SetProcessWindowStation, 0),
            "CloseDesktop" => call!(1, mead_winapi::user32::CloseDesktop, 0),
            "CloseWindowStation" => call!(1, mead_winapi::user32::CloseWindowStation, 0),
            "GetUserObjectInformationW" => call!(5, mead_winapi::user32::GetUserObjectInformationW, 0, 1, 2, 3, 4),
            "CreateWindowStationW" if a[3] == 0 => call!(4, mead_winapi::user32::CreateWindowStationW, 0, 1, 2, 3),
            "CreateDesktopW" if a[5] == 0 => call!(6, mead_winapi::user32::CreateDesktopW, 0, 1, 2, 3, 4, 5),
            "CreateWindowStationW" | "CreateDesktopW" => {
                mead_rt::set_guest_last_error(50);
                (if import.name == "CreateDesktopW" { 6 } else { 4 }, 0)
            }

            "IsDialogMessageA" | "IsDialogMessageW" => {
                if a[1] == 0 { return Some((2, 0)); }
                let message = unsafe { (a[1] as *const [u32; 8]).read_unaligned() };
                let mut wide = widen_message(message);
                (2, unsafe { mead_winapi::user32::IsDialogMessageW(a[0] as usize, wide.as_mut_ptr().cast()) as u32 })
            }
            "PostThreadMessageW" => (
                4, mead_winapi::user32::PostThreadMessageW(a[0], a[1], a[2] as usize, a[3] as i32 as isize) as u32,
            ),
            "LoadCursorA" => call!(2, mead_winapi::user32::LoadCursorA, 0, 1),
            "PostQuitMessage" => {
                mead_winapi::user32::PostQuitMessage(a[0] as i32);
                (1, 0)
            }
            "MonitorFromPoint" => (
                3, mead_winapi::user32::MonitorFromPoint(
                    u64::from(a[0]) | (u64::from(a[1]) << 32), a[2]
                ) as u32,
            ),
            "GetUpdateRect" => call!(3, mead_winapi::user32::GetUpdateRect, 0, 1, 2),
            "GetDpiForWindow" => call!(1, mead_winapi::user32::GetDpiForWindow, 0),
            "GetSystemMetricsForDpi" => call!(2, mead_winapi::user32::GetSystemMetricsForDpi, 0, 1),
            "AdjustWindowRectExForDpi" => call!(
                5,
                mead_winapi::user32::AdjustWindowRectExForDpi,
                0,
                1,
                2,
                3,
                4
            ),
            "GetWindowDpiAwarenessContext" => {
                call!(1, mead_winapi::user32::GetWindowDpiAwarenessContext, 0)
            }
            "AreDpiAwarenessContextsEqual" => {
                call!(2, mead_winapi::user32::AreDpiAwarenessContextsEqual, 0, 1)
            }
            "SystemParametersInfoForDpi" => call!(
                5,
                mead_winapi::user32::SystemParametersInfoForDpi,
                0,
                1,
                2,
                3,
                4
            ),
            "SetThreadDpiAwarenessContext" => (
                1,
                mead_winapi::user32::SetThreadDpiAwarenessContext(a[0] as i32 as isize) as u32,
            ),
            "IsWindowUnicode" => (1, mead_winapi::user32::IsWindow(a[0] as usize) as u32),
            "GetMenuItemID" => call!(2, mead_winapi::user32::GetMenuItemID, 0, 1),
            "GetMenuState" => call!(3, mead_winapi::user32::GetMenuState, 0, 1, 2),
            "RemoveMenu" => call!(3, mead_winapi::user32::RemoveMenu, 0, 1, 2),
            "DeleteMenu" => call!(3, mead_winapi::user32::DeleteMenu, 0, 1, 2),
            "SendNotifyMessageW" => (
                4,
                mead_winapi::user32::PostMessageW(
                    a[0] as usize,
                    a[1],
                    a[2] as usize,
                    a[3] as i32 as isize,
                ) as u32,
            ),
            "BeginPaint" if a[1] != 0 => {
                let mut wide = [0u8; 72];
                let hdc =
                    unsafe { mead_winapi::user32::BeginPaint(a[0] as usize, wide.as_mut_ptr()) };
                if hdc != 0 {
                    unsafe {
                        (a[1] as *mut u32).write_unaligned(hdc as u32);
                        ptr::copy_nonoverlapping(wide.as_ptr().add(8), (a[1] + 4) as *mut u8, 60);
                    }
                }
                (2, hdc as u32)
            }
            "EndPaint" if a[1] != 0 => {
                let hdc = unsafe { (a[1] as *const u32).read_unaligned() } as usize;
                (2, unsafe {
                    mead_winapi::user32::EndPaint(a[0] as usize, (&hdc as *const usize).cast())
                } as u32)
            }
            "DrawTextExW" => call!(6, mead_winapi::user32::DrawTextExW, 0, 1, 2, 3, 4, 5),
            "MessageBoxW" => call!(4, mead_winapi::user32::MessageBoxW, 0, 1, 2, 3),
            "CreateCaret" => call!(4, mead_winapi::user32::CreateCaret, 0, 1, 2, 3),
            "DestroyCaret" => call!(0, mead_winapi::user32::DestroyCaret),
            "GetCaretPos" => call!(1, mead_winapi::user32::GetCaretPos, 0),
            "SetCaretPos" => call!(2, mead_winapi::user32::SetCaretPos, 0, 1),
            "HideCaret" => call!(1, mead_winapi::user32::HideCaret, 0),
            "ShowCaret" => call!(1, mead_winapi::user32::ShowCaret, 0),
            "GetCaretBlinkTime" => call!(0, mead_winapi::user32::GetCaretBlinkTime),
            "GetDoubleClickTime" => call!(0, mead_winapi::user32::GetDoubleClickTime),
            "SetDoubleClickTime" => call!(1, mead_winapi::user32::SetDoubleClickTime, 0),
            "SetCaretBlinkTime" => call!(1, mead_winapi::user32::SetCaretBlinkTime, 0),
            "MessageBoxA" => {
                let wide = |address: u32| -> Vec<u16> {
                    let string = if address == 0 {
                        String::new()
                    } else {
                        unsafe { CStr::from_ptr(address as *const std::ffi::c_char) }
                            .to_string_lossy()
                            .into_owned()
                    };
                    string.encode_utf16().chain([0]).collect()
                };
                let text = wide(a[1]);
                let caption = wide(a[2]);
                (4, unsafe {
                    mead_winapi::user32::MessageBoxW(
                        a[0] as usize,
                        text.as_ptr(),
                        caption.as_ptr(),
                        a[3],
                    )
                } as u32)
            }
            "CharLowerBuffW" | "CharUpperBuffW" => {
                let upper = import.name == "CharUpperBuffW";
                for index in 0..a[1] as usize {
                    let unit = unsafe { (a[0] as *mut u16).add(index) };
                    if let Some(character) = char::from_u32(unsafe { unit.read() } as u32) {
                        let converted = if upper {
                            character.to_uppercase().next()
                        } else {
                            character.to_lowercase().next()
                        };
                        if let Some(converted) = converted.filter(|c| c.len_utf16() == 1) {
                            unsafe { unit.write(converted as u16) };
                        }
                    }
                }
                (2, a[1])
            }
            "PeekMessageW" | "PeekMessageA" | "GetMessageW" => {
                let mut wide = [0u64; 6];
                let blocking = import.name == "GetMessageW";
                let result = unsafe {
                    if blocking {
                        mead_winapi::user32::GetMessageW(
                            wide.as_mut_ptr().cast(),
                            a[1] as usize,
                            a[2],
                            a[3],
                        )
                    } else {
                        mead_winapi::user32::PeekMessageW(
                            wide.as_mut_ptr().cast(),
                            a[1] as usize,
                            a[2],
                            a[3],
                            a[4],
                        )
                    }
                };
                if result > 0 || (blocking && result == 0) {
                    if result > 0 && (blocking || a[4] & 1 != 0) {
                        mead_winapi::user32::record_x86_dequeued_key(
                            wide[1] as u32, wide[2] as usize, wide[3] as usize,
                        );
                    }
                    let message = [
                        wide[0] as u32,
                        wide[1] as u32,
                        wide[2] as u32,
                        wide[3] as u32,
                        wide[4] as u32,
                        (wide[4] >> 32) as u32,
                        wide[5] as u32,
                        (wide[5] >> 32) as u32,
                    ];
                    unsafe { (a[0] as *mut [u32; 8]).write_unaligned(message) };
                }
                (if blocking { 4 } else { 5 }, result as u32)
            }
            "TranslateMessage" | "DispatchMessageW" | "DispatchMessageA" => {
                let message = unsafe { (a[0] as *const [u32; 8]).read_unaligned() };
                let wide = widen_message(message);
                (1, unsafe {
                    if import.name == "TranslateMessage" {
                        mead_winapi::user32::TranslateMessage(wide.as_ptr().cast()) as u32
                    } else {
                        mead_winapi::user32::DispatchMessageW(wide.as_ptr().cast()) as u32
                    }
                })
            }
            "TranslateAcceleratorW" | "TranslateAcceleratorA" => (
                3,
                unsafe { mead_winapi::user32::translate_accelerator_x86(
                    a[0] as usize, a[1] as usize, a[2] as *const u32, import.name.ends_with('A'),
                ) } as u32,
            ),
            "CreateWindowExW" => call!(
                12,
                mead_winapi::user32::CreateWindowExW,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11
            ),
            "CharLowerW" => {
                let lower = |unit| {
                    char::from_u32(u32::from(unit))
                        .and_then(|c| c.to_lowercase().next())
                        .filter(|c| c.len_utf16() == 1)
                        .map_or(unit, |c| c as u16)
                };
                if a[0] <= 0xffff {
                    (1, lower(a[0] as u16) as u32)
                } else {
                    let mut cursor = a[0] as *mut u16;
                    unsafe {
                        while cursor.read_unaligned() != 0 {
                            cursor.write_unaligned(lower(cursor.read_unaligned()));
                            cursor = cursor.add(1);
                        }
                    }
                    (1, a[0])
                }
            }
            "CharUpperW" => call!(1, mead_winapi::user32::CharUpperW, 0),
            "MsgWaitForMultipleObjects" if a[0] <= 64 => {
                let handles: Vec<_> = (0..a[0])
                    .map(|i| unsafe {
                        (a[1] as *const u32).add(i as usize).read_unaligned() as usize
                    })
                    .collect();
                (5, unsafe {
                    mead_winapi::user32::MsgWaitForMultipleObjects(
                        a[0],
                        handles.as_ptr(),
                        a[2] as i32,
                        a[3],
                        a[4],
                    )
                })
            }
            "LoadStringA" => call!(4, k::LoadStringA, 0, 1, 2, 3),
            "LoadStringW" if a[3] != 0 => call!(4, k::LoadStringW, 0, 1, 2, 3),
            "LoadStringW" => {
                if a[2] == 0 {
                    mead_rt::set_guest_last_error(87);
                    return Some((4, 0));
                }
                let mut text = ptr::null::<u16>();
                let count = unsafe { k::LoadStringW(
                    a[0] as usize, a[1], (&mut text as *mut *const u16).cast(), 0,
                ) };
                if text.is_null() {
                    return Some((4, 0));
                }
                let address = low_allocate(allocations, count as usize * 2);
                if address == 0 {
                    mead_rt::set_guest_last_error(8);
                    return Some((4, 0));
                }
                unsafe {
                    ptr::copy_nonoverlapping(text, address as *mut u16, count as usize);
                    (a[2] as *mut u32).write_unaligned(address);
                }
                (4, count as u32)
            }
            "CharPrevW" => (2, if a[1] > a[0] { a[1] - 2 } else { a[0] }),
            "CharToOemA" => call!(2, mead_winapi::user32::oem::CharToOemA, 0, 1),
            "CharToOemW" => call!(2, mead_winapi::user32::oem::CharToOemW, 0, 1),
            "OemToCharA" => call!(2, mead_winapi::user32::oem::OemToCharA, 0, 1),
            "OemToCharW" => call!(2, mead_winapi::user32::oem::OemToCharW, 0, 1),
            "CharToOemBuffA" => call!(3, mead_winapi::user32::oem::CharToOemBuffA, 0, 1, 2),
            "CharToOemBuffW" => call!(3, mead_winapi::user32::oem::CharToOemBuffW, 0, 1, 2),
            "OemToCharBuffA" => call!(3, mead_winapi::user32::oem::OemToCharBuffA, 0, 1, 2),
            "OemToCharBuffW" => call!(3, mead_winapi::user32::oem::OemToCharBuffW, 0, 1, 2),
            "CharNextA" => (
                1,
                a[0] + u32::from(a[0] != 0 && unsafe { (a[0] as *const u8).read() } != 0),
            ),
            "CharNextW" => call!(1, mead_winapi::user32::CharNextW, 0),
            "wsprintfW" => {
                // The x86 caller cleans up cdecl arguments. Widen the words
                // for the Win64 va_list consumed by Mead's formatter.
                let mut arguments = [0u64; 64];
                for (slot, word) in arguments.iter_mut().zip(&a[2..]) {
                    *slot = u64::from(*word);
                }
                (0, unsafe {
                    mead_winapi::user32::wvsprintfW(
                        a[0] as *mut u16,
                        a[1] as *const u16,
                        arguments.as_ptr() as usize,
                    )
                } as u32)
            }
            "LoadImageW" => call!(6, mead_winapi::user32::LoadImageW, 0, 1, 2, 3, 4, 5),
            "LoadCursorW" => call!(2, mead_winapi::user32::LoadCursorW, 0, 1),
            "SetCursor" => call!(1, mead_winapi::user32::SetCursor, 0),
            "GetSysColor" => call!(1, mead_winapi::user32::GetSysColor, 0),
            "GetNextDlgTabItem" => call!(3, mead_winapi::user32::GetNextDlgTabItem, 0, 1, 2),
            "GetDlgItem" => call!(2, mead_winapi::user32::GetDlgItem, 0, 1),
            "SetForegroundWindow" => call!(1, mead_winapi::user32::SetForegroundWindow, 0),
            "SetWindowTextW" => call!(2, mead_winapi::user32::SetWindowTextW, 0, 1),
            "IsWindow" => call!(1, mead_winapi::user32::IsWindow, 0),
            "ShowWindow" => call!(2, mead_winapi::user32::ShowWindow, 0, 1),
            "SendMessageTimeoutW" if a[0] == 0xffff => {
                let result = mead_winapi::user32::broadcast_message(
                    a[1],
                    a[2] as usize,
                    a[3] as i32 as isize,
                );
                if a[6] != 0 {
                    unsafe { (a[6] as *mut u32).write_unaligned(result as u32) };
                }
                (7, 1)
            }
            "GetClassInfoW" => {
                let mut info = [0u64; 10];
                let found = unsafe {
                    mead_winapi::user32::GetClassInfoExW(
                        a[0] as usize,
                        a[1] as *const u16,
                        info.as_mut_ptr().cast(),
                    )
                };
                if found != 0 && a[2] != 0 {
                    let fields = [
                        (info[0] >> 32) as u32,
                        info[1] as u32,
                        info[2] as u32,
                        (info[2] >> 32) as u32,
                        info[3] as u32,
                        info[4] as u32,
                        info[5] as u32,
                        info[6] as u32,
                        info[7] as u32,
                        a[1],
                    ];
                    unsafe { (a[2] as *mut [u32; 10]).write_unaligned(fields) };
                }
                (3, found as u32)
            }
            "RegisterClassW" if a[0] != 0 => {
                let fields = unsafe { (a[0] as *const [u32; 10]).read_unaligned() };
                let info = [
                    u64::from(fields[0]) << 32 | 80,
                    fields[1].into(),
                    u64::from(fields[2]) | u64::from(fields[3]) << 32,
                    fields[4].into(),
                    fields[5].into(),
                    fields[6].into(),
                    fields[7].into(),
                    fields[8].into(),
                    fields[9].into(),
                    0,
                ];
                (
                    1,
                    unsafe { mead_winapi::user32::RegisterClassExW(info.as_ptr().cast()) } as u32,
                )
            }
            "EndDialog" => call!(2, mead_winapi::user32::EndDialog, 0, 1),
            "SetDlgItemTextW" => call!(3, mead_winapi::user32::SetDlgItemTextW, 0, 1, 2),
            "GetDlgItemTextW" => call!(4, mead_winapi::user32::GetDlgItemTextW, 0, 1, 2, 3),
            "GetWindowRect" => call!(2, mead_winapi::user32::GetWindowRect, 0, 1),
            "GetClientRect" => call!(2, mead_winapi::user32::GetClientRect, 0, 1),
            "SetWindowPos" => call!(7, mead_winapi::user32::SetWindowPos, 0, 1, 2, 3, 4, 5, 6),
            "IsWindowVisible" => call!(1, mead_winapi::user32::IsWindowVisible, 0),
            "IsWindowEnabled" => call!(1, mead_winapi::user32::IsWindowEnabled, 0),
            "EnableWindow" => call!(2, mead_winapi::user32::EnableWindow, 0, 1),
            "GetDC" => call!(1, mead_winapi::user32::GetDC, 0),
            "ReleaseDC" => call!(2, mead_winapi::user32::ReleaseDC, 0, 1),
            "ScreenToClient" => call!(2, mead_winapi::user32::ScreenToClient, 0, 1),
            "InvalidateRect" => call!(3, mead_winapi::user32::InvalidateRect, 0, 1, 2),
            "CheckDlgButton" => call!(3, mead_winapi::user32::CheckDlgButton, 0, 1, 2),
            "DefWindowProcW" => call!(4, mead_winapi::user32::DefWindowProcW, 0, 1, 2, 3),
            "DefDlgProcA" | "DefDlgProcW" => call!(4, mead_winapi::user32::DefDlgProcA, 0, 1, 2, 3),
            "GetWindowLongW" => call!(2, mead_winapi::user32::GetWindowLongPtrW, 0, 1),
            "GetMenu" => call!(1, mead_winapi::user32::GetMenu, 0),
            "GetSystemMenu" => call!(2, mead_winapi::user32::GetSystemMenu, 0, 1),
            "EnableMenuItem" => call!(3, mead_winapi::user32::EnableMenuItem, 0, 1, 2),
            "CreatePopupMenu" => call!(0, mead_winapi::user32::CreatePopupMenu),
            "AppendMenuW" => call!(4, mead_winapi::user32::AppendMenuW, 0, 1, 2, 3),
            "GetClassLongW" => call!(2, mead_winapi::user32::GetClassLongW, 0, 1),
            "SetClassLongW" => call!(3, mead_winapi::user32::SetClassLongW, 0, 1, 2),
            "SystemParametersInfoW" => {
                call!(4, mead_winapi::user32::SystemParametersInfoW, 0, 1, 2, 3)
            }
            "FillRect" => call!(3, mead_winapi::user32::FillRect, 0, 1, 2),
            "DrawTextW" => call!(5, mead_winapi::user32::DrawTextW, 0, 1, 2, 3, 4),
            "SetTimer" if a[3] == 0 => call!(4, mead_winapi::user32::SetTimer, 0, 1, 2, 3),
            "FindWindowExW" => call!(4, mead_winapi::user32::FindWindowExW, 0, 1, 2, 3),
            "MessageBoxIndirectW" if a[0] != 0 => {
                let fields = unsafe { (a[0] as *const [u32; 10]).read_unaligned() };
                if fields[0] != 40 || fields[3] <= 0xffff || fields[4] <= 0xffff || fields[8] != 0 {
                    (1, 0)
                } else {
                    (1, unsafe {
                        mead_winapi::user32::MessageBoxW(
                            fields[1] as usize,
                            fields[3] as *const u16,
                            fields[4] as *const u16,
                            fields[5],
                        )
                    } as u32)
                }
            }
            "GetSystemMetrics" => call!(1, mead_winapi::user32::GetSystemMetrics, 0),
            "RegisterWindowMessageW" => call!(1, mead_winapi::user32::RegisterWindowMessageW, 0),
            "KillTimer" => call!(2, mead_winapi::user32::KillTimer, 0, 1),
            "SetPropW" => call!(3, mead_winapi::user32::SetPropW, 0, 1, 2),
            "GetPropW" => call!(2, mead_winapi::user32::GetPropW, 0, 1),
            "RemovePropW" => call!(2, mead_winapi::user32::RemovePropW, 0, 1),
            "PostMessageW" => call!(4, mead_winapi::user32::PostMessageW, 0, 1, 2, 3),
            "SetParent" => call!(2, mead_winapi::user32::SetParent, 0, 1),
            "GetKeyboardLayout" => call!(1, mead_winapi::user32::GetKeyboardLayout, 0),
            "SetActiveWindow" => call!(1, mead_winapi::user32::SetActiveWindow, 0),
            "GetActiveWindow" => call!(0, mead_winapi::user32::GetActiveWindow),
            "IsChild" => call!(2, mead_winapi::user32::IsChild, 0, 1),
            "GetClassNameW" => call!(3, mead_winapi::user32::GetClassNameW, 0, 1, 2),
            "GetWindowTextW" => call!(3, mead_winapi::user32::GetWindowTextW, 0, 1, 2),
            "SetFocus" => call!(1, mead_winapi::user32::SetFocus, 0),
            "GetFocus" => call!(0, mead_winapi::user32::GetFocus),
            "MoveWindow" => call!(6, mead_winapi::user32::MoveWindow, 0, 1, 2, 3, 4, 5),
            "ClientToScreen" => call!(2, mead_winapi::user32::ClientToScreen, 0, 1),
            "GetCursorPos" => call!(1, mead_winapi::user32::GetCursorPos, 0),
            "SetCursorPos" => call!(2, mead_winapi::user32::SetCursorPos, 0, 1),
            "SetCapture" => call!(1, mead_winapi::user32::SetCapture, 0),
            "ReleaseCapture" => call!(0, mead_winapi::user32::ReleaseCapture),
            "FrameRect" => call!(3, mead_winapi::user32::FrameRect, 0, 1, 2),
            "SetRect" => call!(5, mead_winapi::user32::SetRect, 0, 1, 2, 3, 4),
            "ValidateRect" => call!(2, mead_winapi::user32::ValidateRect, 0, 1),
            "UpdateWindow" => call!(1, mead_winapi::user32::UpdateWindow, 0),
            "RegisterClipboardFormatW" => {
                call!(1, mead_winapi::user32::RegisterClipboardFormatW, 0)
            }
            "CreateMenu" => call!(0, mead_winapi::user32::CreateMenu),
            "DestroyMenu" => call!(1, mead_winapi::user32::DestroyMenu, 0),
            "LoadMenuW" => call!(2, mead_winapi::user32::LoadMenuW, 0, 1),
            "LoadMenuA" => call!(2, mead_winapi::user32::LoadMenuA, 0, 1),
            "LoadAcceleratorsW" => call!(2, mead_winapi::user32::LoadAcceleratorsW, 0, 1),
            "LoadAcceleratorsA" => call!(2, mead_winapi::user32::LoadAcceleratorsA, 0, 1),
            "CreateAcceleratorTableW" => call!(2, mead_winapi::user32::CreateAcceleratorTableW, 0, 1),
            "CreateAcceleratorTableA" => call!(2, mead_winapi::user32::CreateAcceleratorTableA, 0, 1),
            "CopyAcceleratorTableW" => call!(3, mead_winapi::user32::CopyAcceleratorTableW, 0, 1, 2),
            "CopyAcceleratorTableA" => call!(3, mead_winapi::user32::CopyAcceleratorTableA, 0, 1, 2),
            "DestroyAcceleratorTable" => call!(1, mead_winapi::user32::DestroyAcceleratorTable, 0),
            "SetMenu" => call!(2, mead_winapi::user32::SetMenu, 0, 1),
            "CheckMenuItem" => call!(3, mead_winapi::user32::CheckMenuItem, 0, 1, 2),
            "GetSubMenu" => call!(2, mead_winapi::user32::GetSubMenu, 0, 1),
            "IsIconic" => call!(1, mead_winapi::user32::IsIconic, 0),
            "GetSysColorBrush" => call!(1, mead_winapi::user32::GetSysColorBrush, 0),
            "AdjustWindowRectEx" => call!(4, mead_winapi::user32::AdjustWindowRectEx, 0, 1, 2, 3),
            "GetForegroundWindow" => call!(0, mead_winapi::user32::GetForegroundWindow),
            "GetKeyState" => call!(1, mead_winapi::user32::GetKeyState, 0),
            "MessageBeep" => call!(1, mead_winapi::user32::MessageBeep, 0),
            "DrawMenuBar" => call!(1, mead_winapi::user32::DrawMenuBar, 0),
            "GetScrollPos" => call!(2, mead_winapi::user32::GetScrollPos, 0, 1),
            "GetScrollRange" => call!(4, mead_winapi::user32::GetScrollRange, 0, 1, 2, 3),
            "SetScrollRange" => call!(5, mead_winapi::user32::SetScrollRange, 0, 1, 2, 3, 4),
            "SetScrollInfo" => call!(4, mead_winapi::user32::SetScrollInfo, 0, 1, 2, 3),
            "GetScrollInfo" => call!(3, mead_winapi::user32::GetScrollInfo, 0, 1, 2),
            "GetWindow" => call!(2, mead_winapi::user32::GetWindow, 0, 1),
            "GetLastActivePopup" => call!(1, mead_winapi::user32::GetLastActivePopup, 0),
            "GetTopWindow" => call!(1, mead_winapi::user32::GetTopWindow, 0),
            "GetAncestor" => call!(2, mead_winapi::user32::GetAncestor, 0, 1),
            "IsRectEmpty" => call!(1, mead_winapi::user32::IsRectEmpty, 0),
            "GetParent" => call!(1, mead_winapi::user32::GetParent, 0),
            "EnumThreadWindows" => call!(3, mead_winapi::user32::EnumThreadWindows, 0, 1, 2),
            "EnumWindows" => (2, unsafe {
                mead_winapi::user32::EnumChildWindows(0, a[0] as usize, a[1] as i32 as isize)
            } as u32),
            "GetWindowThreadProcessId" => {
                call!(2, mead_winapi::user32::GetWindowThreadProcessId, 0, 1)
            }
            "GetGUIThreadInfo" => call!(2, mead_winapi::user32::get_gui_thread_info32, 0, 1),
            "EnumChildWindows" => call!(3, mead_winapi::user32::EnumChildWindows, 0, 1, 2),
            "DrawIcon" => (
                4,
                mead_winapi::user32::DrawIconEx(
                    a[0] as usize,
                    a[1] as i32,
                    a[2] as i32,
                    a[3] as usize,
                    0,
                    0,
                    0,
                    0,
                    3,
                ) as u32,
            ),
            "DrawIconEx" => call!(
                9,
                mead_winapi::user32::DrawIconEx,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8
            ),
            "WaitMessage" => (
                0,
                u32::from(
                    unsafe {
                        mead_winapi::user32::MsgWaitForMultipleObjects(
                            0,
                            ptr::null(),
                            0,
                            u32::MAX,
                            0x04ff,
                        )
                    } == 0,
                ),
            ),
            "SetWinEventHook" => call!(7, mead_winapi::user32::SetWinEventHook, 0, 1, 2, 3, 4, 5, 6),
            "UnhookWinEvent" => call!(1, mead_winapi::user32::UnhookWinEvent, 0),
            "NotifyWinEvent" => {
                mead_winapi::user32::NotifyWinEvent(a[0], a[1] as usize, a[2] as i32, a[3] as i32);
                (4, 0)
            }
            "GetMessageExtraInfo" => call!(0, mead_winapi::user32::GetMessageExtraInfo),
            "SetMessageExtraInfo" => (1, mead_winapi::user32::SetMessageExtraInfo(a[0] as i32 as isize) as u32),
            "MapWindowPoints" => call!(4, mead_winapi::user32::MapWindowPoints, 0, 1, 2, 3),
            "ScrollWindowEx" => call!(
                8,
                mead_winapi::user32::ScrollWindowEx,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7
            ),
            "ScrollWindow" => (
                5,
                u32::from(
                    unsafe {
                        mead_winapi::user32::ScrollWindowEx(
                            a[0] as usize,
                            a[1] as i32,
                            a[2] as i32,
                            a[3] as *const [i32; 4],
                            a[4] as *const [i32; 4],
                            0,
                            ptr::null_mut(),
                            2,
                        )
                    } != 0,
                ),
            ),
            "WindowFromPoint" => {
                let point = u64::from(a[0]) | (u64::from(a[1]) << 32);
                (2, mead_winapi::user32::WindowFromPoint(point) as u32)
            }
            "GetCapture" => call!(0, mead_winapi::user32::GetCapture),
            "IsZoomed" => call!(1, mead_winapi::user32::IsZoomed, 0),
            "GetWindowTextLengthW" => call!(1, mead_winapi::user32::GetWindowTextLengthW, 0),
            "SetRectEmpty" => {
                (
                    1,
                    unsafe { mead_winapi::user32::SetRect(a[0] as *mut i32, 0, 0, 0, 0) } as u32,
                )
            }
            "OffsetRect" | "InflateRect" if a[0] != 0 => {
                let rect = a[0] as *mut [i32; 4];
                let [left, top, right, bottom] = unsafe { rect.read_unaligned() };
                let (x, y) = (a[1] as i32, a[2] as i32);
                let updated = if import.name == "OffsetRect" {
                    [
                        left.wrapping_add(x),
                        top.wrapping_add(y),
                        right.wrapping_add(x),
                        bottom.wrapping_add(y),
                    ]
                } else {
                    [
                        left.wrapping_sub(x),
                        top.wrapping_sub(y),
                        right.wrapping_add(x),
                        bottom.wrapping_add(y),
                    ]
                };
                unsafe { rect.write_unaligned(updated) };
                (3, 1)
            }
            "DestroyCursor" => {
                // Stock cursors in the software renderer are shared by the process.
                mead_rt::set_guest_last_error(1402);
                (1, 0)
            }
            "GetIconInfo" => call!(2, mead_winapi::user32::GetIconInfo32, 0, 1),
            "LoadIconW" => call!(2, mead_winapi::user32::LoadIconW, 0, 1),
            "DestroyIcon" => call!(1, mead_winapi::user32::DestroyIcon, 0),
            "LoadBitmapW" => call!(2, mead_winapi::user32::LoadBitmapW, 0, 1),
            "MonitorFromWindow" => call!(2, mead_winapi::user32::MonitorFromWindow, 0, 1),
            "GetMonitorInfoW" => call!(2, mead_winapi::user32::GetMonitorInfoW, 0, 1),
            "RedrawWindow" => call!(4, mead_winapi::user32::RedrawWindow, 0, 1, 2, 3),
            "GetDlgCtrlID" => call!(1, mead_winapi::user32::GetDlgCtrlID, 0),
            "DrawFocusRect" => call!(2, mead_winapi::user32::DrawFocusRect, 0, 1),
            "MapVirtualKeyW" => call!(2, mead_winapi::user32::MapVirtualKeyW, 0, 1),
            "UnregisterClassW" => call!(2, mead_winapi::user32::UnregisterClassW, 0, 1),
            "SetScrollPos" => call!(4, mead_winapi::user32::SetScrollPos, 0, 1, 2, 3),
            "GetKeyboardState" => call!(1, mead_winapi::user32::GetKeyboardState, 0),
            "GetWindowPlacement" => call!(2, mead_winapi::user32::GetWindowPlacement, 0, 1),
            "SetWindowPlacement" => call!(2, mead_winapi::user32::SetWindowPlacement, 0, 1),
            "InsertMenuW" => call!(5, mead_winapi::user32::InsertMenuW, 0, 1, 2, 3, 4),
            _ => return None,
        });
    }
    if dll.eq_ignore_ascii_case("msimg32.dll") && import.name == "AlphaBlend" {
        return Some(call!(
            11,
            mead_winapi::user32::GdiAlphaBlend,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10
        ));
    }
    if dll.eq_ignore_ascii_case("gdi32.dll") {
        return Some(match import.name.as_str() {
            "GetDeviceCaps" => call!(2, mead_winapi::user32::GetDeviceCaps, 0, 1),
            "DeleteObject" => call!(1, mead_winapi::user32::DeleteObject, 0),
            "SelectObject" => call!(2, mead_winapi::user32::SelectObject, 0, 1),
            "SetBkMode" => call!(2, mead_winapi::user32::SetBkMode, 0, 1),
            "SetTextColor" => call!(2, mead_winapi::user32::SetTextColor, 0, 1),
            "SetBkColor" => call!(2, mead_winapi::user32::SetBkColor, 0, 1),
            "CreateFontIndirectW" => call!(1, mead_winapi::user32::CreateFontIndirectW, 0),
            "GetObjectA" => call!(3, mead_winapi::user32::GetObjectA32, 0, 1, 2),
            "GetObjectType" => call!(1, mead_winapi::user32::GetObjectType, 0),
            "GetCurrentObject" => call!(2, mead_winapi::user32::GetCurrentObject, 0, 1),
            "GetObjectW" => call!(3, mead_winapi::user32::GetObjectW32, 0, 1, 2),
            "CreateDIBitmap" => call!(6, mead_winapi::user32::CreateDIBitmap32, 0, 1, 2, 3, 4, 5),
            "CreateDIBSection" => {
                call!(6, mead_winapi::user32::CreateDIBSection32, 0, 1, 2, 3, 4, 5)
            }
            "GetDIBColorTable" => call!(4, mead_winapi::user32::GetDIBColorTable, 0, 1, 2, 3),
            "SetDIBColorTable" => call!(4, mead_winapi::user32::SetDIBColorTable, 0, 1, 2, 3),
            "GetBitmapBits" => call!(3, mead_winapi::user32::GetBitmapBits, 0, 1, 2),
            "SetBitmapBits" => call!(3, mead_winapi::user32::SetBitmapBits, 0, 1, 2),
            "CreateBitmap" => call!(5, mead_winapi::user32::CreateBitmap, 0, 1, 2, 3, 4),
            "CreateBrushIndirect" if a[0] != 0 => {
                let [style, color, _hatch] = unsafe { (a[0] as *const [u32; 3]).read_unaligned() };
                let brush = match style {
                    0 => mead_winapi::user32::CreateSolidBrush(color),
                    1 => mead_winapi::user32::GetStockObject(5),
                    _ => 0,
                };
                (1, brush as u32)
            }
            "CreatePenIndirect" if a[0] != 0 => {
                let [style, width, _, color] =
                    unsafe { (a[0] as *const [u32; 4]).read_unaligned() };
                (
                    1,
                    mead_winapi::user32::CreatePen(style as i32, width as i32, color) as u32,
                )
            }
            "GdiFlush" => call!(0, mead_winapi::user32::GdiFlush),
            "UnrealizeObject" => call!(1, mead_winapi::user32::UnrealizeObject, 0),
            "SetROP2" => call!(2, mead_winapi::user32::SetROP2, 0, 1),
            "GetWindowOrgEx" | "GetViewportOrgEx" | "GetBrushOrgEx" => {
                let kind = match import.name.as_str() {
                    "GetWindowOrgEx" => 0,
                    "GetViewportOrgEx" => 1,
                    _ => 2,
                };
                (2, unsafe {
                    mead_winapi::user32::dc_origin(a[0] as usize, kind, None, a[1] as *mut [i32; 2])
                } as u32)
            }
            "SetWindowOrgEx" | "SetViewportOrgEx" | "SetBrushOrgEx" => {
                let kind = match import.name.as_str() {
                    "SetWindowOrgEx" => 0,
                    "SetViewportOrgEx" => 1,
                    _ => 2,
                };
                (4, unsafe {
                    mead_winapi::user32::dc_origin(
                        a[0] as usize,
                        kind,
                        Some([a[1] as i32, a[2] as i32]),
                        a[3] as *mut [i32; 2],
                    )
                } as u32)
            }
            "GetCurrentPositionEx" => call!(2, mead_winapi::user32::GetCurrentPositionEx, 0, 1),
            "SaveDC" => call!(1, mead_winapi::user32::SaveDC, 0),
            "RestoreDC" => call!(2, mead_winapi::user32::RestoreDC, 0, 1),
            "ExcludeClipRect" => call!(5, mead_winapi::user32::ExcludeClipRect, 0, 1, 2, 3, 4),
            "RectVisible" => call!(2, mead_winapi::user32::RectVisible, 0, 1),
            "GetClipBox" => call!(2, mead_winapi::user32::GetClipBox, 0, 1),
            "IntersectClipRect" => call!(5, mead_winapi::user32::IntersectClipRect, 0, 1, 2, 3, 4),
            "GetStretchBltMode" => call!(1, mead_winapi::user32::GetStretchBltMode, 0),
            "SetStretchBltMode" => call!(2, mead_winapi::user32::SetStretchBltMode, 0, 1),
            "PatBlt" => call!(6, mead_winapi::user32::PatBlt, 0, 1, 2, 3, 4, 5),
            "StretchBlt" => call!(
                11,
                mead_winapi::user32::StretchBlt,
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10
            ),
            "CreateHalftonePalette" => call!(1, mead_winapi::user32::CreateHalftonePalette, 0),
            "CreatePalette" => call!(1, mead_winapi::user32::CreatePalette, 0),
            "SelectPalette" => call!(3, mead_winapi::user32::SelectPalette, 0, 1, 2),
            "RealizePalette" => call!(1, mead_winapi::user32::RealizePalette, 0),
            "ResizePalette" => call!(2, mead_winapi::user32::ResizePalette, 0, 1),
            "AnimatePalette" => call!(4, mead_winapi::user32::AnimatePalette, 0, 1, 2, 3),
            "SetPaletteEntries" => call!(4, mead_winapi::user32::SetPaletteEntries, 0, 1, 2, 3),
            "GetPixel" => call!(3, mead_winapi::user32::GetPixel, 0, 1, 2),
            "SetPixel" => call!(4, mead_winapi::user32::SetPixel, 0, 1, 2, 3),
            "SetPixelV" => call!(4, mead_winapi::user32::SetPixelV, 0, 1, 2, 3),
            "GetNearestColor" => call!(2, mead_winapi::user32::GetNearestColor, 0, 1),
            "GetNearestPaletteIndex" => call!(2, mead_winapi::user32::GetNearestPaletteIndex, 0, 1),
            "GetPaletteEntries" => call!(4, mead_winapi::user32::GetPaletteEntries, 0, 1, 2, 3),
            "GetStockObject" => call!(1, mead_winapi::user32::GetStockObject, 0),
            "CreateSolidBrush" => call!(1, mead_winapi::user32::CreateSolidBrush, 0),
            "CreateCompatibleBitmap" => {
                call!(3, mead_winapi::user32::CreateCompatibleBitmap32, 0, 1, 2)
            }
            "CreateCompatibleDC" => call!(1, mead_winapi::user32::CreateCompatibleDC, 0),
            "CreateDCW" => call!(4, mead_winapi::user32::CreateDCW, 0, 1, 2, 3),
            "DeleteDC" => call!(1, mead_winapi::user32::DeleteDC, 0),
            "GetTextMetricsW" => call!(2, mead_winapi::user32::GetTextMetricsW, 0, 1),
            "GetTextExtentPointW" | "GetTextExtentPoint32W" => {
                call!(4, mead_winapi::user32::GetTextExtentPoint32W, 0, 1, 2, 3)
            }
            "Rectangle" => call!(5, mead_winapi::user32::Rectangle, 0, 1, 2, 3, 4),
            "CreateRectRgn" => call!(4, mead_winapi::user32::CreateRectRgn, 0, 1, 2, 3),
            "MoveToEx" => call!(4, mead_winapi::user32::MoveToEx, 0, 1, 2, 3),
            "LineTo" => call!(3, mead_winapi::user32::LineTo, 0, 1, 2),
            "BitBlt" => call!(9, mead_winapi::user32::BitBlt, 0, 1, 2, 3, 4, 5, 6, 7, 8),
            "StretchDIBits" => call!(
                13, mead_winapi::user32::StretchDIBits, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
            ),
            "SetDIBitsToDevice" => call!(12, mead_winapi::user32::SetDIBitsToDevice, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
            "SetDIBits" => call!(7, mead_winapi::user32::SetDIBits, 0, 1, 2, 3, 4, 5, 6),
            "GetDIBits" => call!(7, mead_winapi::user32::GetDIBits, 0, 1, 2, 3, 4, 5, 6),
            "ExtTextOutW" => call!(8, mead_winapi::user32::ExtTextOutW, 0, 1, 2, 3, 4, 5, 6, 7),
            _ => return None,
        });
    }
    if (dll.eq_ignore_ascii_case("comctl32.dll") && import.name == "_TrackMouseEvent")
        || (dll.eq_ignore_ascii_case("user32.dll") && import.name == "TrackMouseEvent")
    {
        if a[0] == 0 {
            return Some((1, 0));
        }
        let [size, flags, window, hover] = unsafe { (a[0] as *const [u32; 4]).read_unaligned() };
        if size != 16 {
            return Some((1, 0));
        }
        let mut wide = [
            24 | (u64::from(flags) << 32),
            u64::from(window),
            u64::from(hover),
        ];
        let result = unsafe { mead_winapi::user32::TrackMouseEvent(wide.as_mut_ptr().cast()) };
        if result != 0 && flags & 0x4000_0000 != 0 {
            unsafe {
                (a[0] as *mut [u32; 4]).write_unaligned([
                    16,
                    (wide[0] >> 32) as u32,
                    wide[1] as u32,
                    wide[2] as u32,
                ])
            };
        }
        return Some((1, result as u32));
    }
    if dll.eq_ignore_ascii_case("comctl32.dll") {
        use mead_winapi::user32::linux_imagelist as list;
        return Some(match import.name.as_str() {
            "InitCommonControlsEx" => call!(1, mead_winapi::user32::InitCommonControlsEx, 0),
            "InitCommonControls" => {
                mead_winapi::user32::InitCommonControls();
                (0, 0)
            }
            "InitializeFlatSB" => call!(1, mead_winapi::user32::InitializeFlatSB, 0),
            "UninitializeFlatSB" => call!(1, mead_winapi::user32::UninitializeFlatSB, 0),
            "FlatSB_GetScrollRange" => call!(4, mead_winapi::user32::GetScrollRange, 0, 1, 2, 3),
            "FlatSB_SetScrollRange" => call!(5, mead_winapi::user32::SetScrollRange, 0, 1, 2, 3, 4),
            "FlatSB_SetScrollInfo" => call!(4, mead_winapi::user32::SetScrollInfo, 0, 1, 2, 3),
            "FlatSB_GetScrollInfo" => call!(3, mead_winapi::user32::GetScrollInfo, 0, 1, 2),
            "FlatSB_SetScrollPos" => call!(4, mead_winapi::user32::SetScrollPos, 0, 1, 2, 3),
            "FlatSB_GetScrollPos" => call!(2, mead_winapi::user32::GetScrollPos, 0, 1),
            "FlatSB_SetScrollProp" => call!(4, mead_winapi::user32::FlatSB_SetScrollProp, 0, 1, 2, 3),
            "FlatSB_GetScrollProp" => call!(3, mead_winapi::user32::FlatSB_GetScrollProp, 0, 1, 2),
            "ImageList_Duplicate" => call!(1, list::ImageList_Duplicate, 0),
            "ImageList_GetIcon" => call!(3, list::ImageList_GetIcon, 0, 1, 2),
            "ImageList_GetBkColor" => call!(1, list::ImageList_GetBkColor, 0),
            "ImageList_Merge" => call!(6, list::ImageList_Merge, 0, 1, 2, 3, 4, 5),
            "ImageList_Copy" => call!(5, list::ImageList_Copy, 0, 1, 2, 3, 4),
            "ImageList_SetImageCount" => call!(2, list::ImageList_SetImageCount, 0, 1),
            "ImageList_GetImageCount" => call!(1, list::ImageList_GetImageCount, 0),
            "ImageList_ReplaceIcon" => call!(3, list::ImageList_ReplaceIcon, 0, 1, 2),
            "ImageList_SetBkColor" => call!(2, list::ImageList_SetBkColor, 0, 1),
            "ImageList_Create" => call!(5, list::ImageList_Create, 0, 1, 2, 3, 4),
            "ImageList_Add" => call!(3, list::ImageList_Add, 0, 1, 2),
            "ImageList_Replace" => call!(4, list::ImageList_Replace, 0, 1, 2, 3),
            "ImageList_AddMasked" => call!(3, list::ImageList_AddMasked, 0, 1, 2),
            "ImageList_Destroy" => call!(1, list::ImageList_Destroy, 0),
            "ImageList_GetImageInfo" => (3, unsafe { list::get_image_info(a[0] as usize, a[1] as i32, a[2] as *mut u8, true) as u32 }),
            "ImageList_GetImageRect" => call!(3, list::ImageList_GetImageRect, 0, 1, 2),
            "ImageList_GetIconSize" => call!(
                3,
                mead_winapi::user32::linux_imagelist::ImageList_GetIconSize,
                0,
                1,
                2
            ),
            "ImageList_SetIconSize" => call!(
                3,
                mead_winapi::user32::linux_imagelist::ImageList_SetIconSize,
                0,
                1,
                2
            ),
            "ImageList_SetOverlayImage" => call!(3, list::ImageList_SetOverlayImage, 0, 1, 2),
            "ImageList_DrawIndirect" => (1, unsafe { list::draw_indirect(a[0] as *const u8, true) as u32 }),
            "ImageList_DrawEx" => call!(10, list::ImageList_DrawEx, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
            "ImageList_Draw" => call!(
                6,
                mead_winapi::user32::linux_imagelist::ImageList_Draw,
                0,
                1,
                2,
                3,
                4,
                5
            ),
            "ImageList_Remove" => call!(
                2,
                mead_winapi::user32::linux_imagelist::ImageList_Remove,
                0,
                1
            ),
            _ => return None,
        });
    }
    None
}

unsafe fn write_guest_file(path: *const u16, bytes: &[u8]) -> u32 {
    let Ok(length) = u32::try_from(bytes.len()) else {
        return 0x8007_0057;
    };
    let handle = unsafe { f::CreateFileW(path, 0x4000_0000, 0, ptr::null(), 2, 0x80, 0) };
    if handle == usize::MAX {
        return 0x8007_0000 | mead_rt::guest_last_error();
    }
    let mut written = 0;
    let result = unsafe {
        f::WriteFile(
            handle,
            bytes.as_ptr(),
            length,
            &mut written,
            ptr::null_mut(),
        )
    };
    let error = if result == 0 { mead_rt::guest_last_error() } else { 29 };
    f::CloseHandle(handle);
    if result == 0 || written as usize != bytes.len() {
        return 0x8007_0000 | error.max(1);
    }
    0
}

// A nonzero unique value formats a name. With zero, reserve the name
// atomically through the same guest path and file APIs used by the installer.
unsafe fn temp_file_name(path: *const u16, prefix: *const u16, unique: u32, out: *mut u16) -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let Some(directory) = (unsafe { mead_rt::wide_to_string(path) }) else {
        return 0;
    };
    if out.is_null() || directory.is_empty() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let prefix: String = unsafe { mead_rt::wide_to_string(prefix) }
        .unwrap_or_default()
        .chars()
        .take(3)
        .collect();
    if prefix.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let directory = directory.trim_end_matches(['\\', '/']);
    for _ in 0..65535 {
        let id = if unique == 0 {
            (NEXT.fetch_add(1, Ordering::Relaxed).wrapping_sub(1)) % 65535 + 1
        } else {
            unique & 0xffff
        };
        let name: Vec<u16> = format!(r"{directory}\{prefix}{id:X}.tmp")
            .encode_utf16()
            .chain([0])
            .collect();
        if name.len() > 260 {
            mead_rt::set_guest_last_error(206);
            return 0;
        }
        if unique == 0 {
            let handle =
                unsafe { f::CreateFileW(name.as_ptr(), 0x40000000, 0, ptr::null(), 1, 0x80, 0) };
            if handle == usize::MAX {
                if k::GetLastError() == 80 || k::GetLastError() == 183 {
                    continue;
                }
                return 0;
            }
            f::CloseHandle(handle);
        }
        unsafe { ptr::copy_nonoverlapping(name.as_ptr(), out, name.len()) };
        return id;
    }
    mead_rt::set_guest_last_error(80);
    0
}

unsafe fn send_tree_message(window: u32, message: u32, wp: u32, lp: u32) -> u32 {
    let insert = matches!(message, 0x1100 | 0x1132);
    let raw = lp as *mut u32;
    let item = unsafe { raw.add(if insert { 2 } else { 0 }) };
    let fields = unsafe { item.cast::<[u32; 10]>().read_unaligned() };
    let mut native = [0u64; 9];
    if insert {
        native[0] = unsafe { raw.read_unaligned() } as i32 as i64 as u64;
        native[1] = unsafe { raw.add(1).read_unaligned() } as i32 as i64 as u64;
    }
    let start = usize::from(insert) * 2;
    native[start..start + 7].copy_from_slice(&[
        fields[0].into(),
        fields[1].into(),
        u64::from(fields[2]) | u64::from(fields[3]) << 32,
        fields[4].into(),
        u64::from(fields[5]) | u64::from(fields[6]) << 32,
        u64::from(fields[7]) | u64::from(fields[8]) << 32,
        fields[9] as i32 as i64 as u64,
    ]);
    let result = mead_winapi::user32::SendMessageW(
        window as usize,
        message,
        wp as usize,
        native.as_mut_ptr() as isize,
    ) as u32;
    if !insert && result != 0 {
        unsafe {
            item.add(2).write_unaligned(native[2] as u32);
            item.add(9).write_unaligned(native[6] as u32);
        }
    }
    result
}

// Host item notifications carry 64-bit handles and lParam, even though
// each handle we expose to this guest fits in a 32-bit word.
unsafe fn notify32(source: usize, target: *mut u32) -> u32 {
    let header = unsafe { (source as *const [u64; 3]).read_unaligned() };
    let code = header[2] as u32;
    let mut words = [0; 26];
    words[..3].copy_from_slice(&[header[0] as u32, header[1] as u32, code]);
    if matches!(code as i32, -451 | -402) {
        words[3] = (header[2] >> 32) as u32;
        for (index, start) in [(0, 4), (1, 14)] {
            let item = unsafe { ((source + 24 + index * 56) as *const [u64; 7]).read_unaligned() };
            words[start..start + 10].copy_from_slice(&[
                item[0] as u32,
                item[1] as u32,
                item[2] as u32,
                (item[2] >> 32) as u32,
                item[3] as u32,
                item[4] as u32,
                (item[4] >> 32) as u32,
                item[5] as u32,
                (item[5] >> 32) as u32,
                item[6] as u32,
            ]);
        }
        words[24] = unsafe { ((source + 136) as *const u32).read_unaligned() };
        words[25] = unsafe { ((source + 140) as *const u32).read_unaligned() };
    }
    unsafe { target.cast::<[u32; 26]>().write(words) };
    target as u32
}

unsafe fn send_list_message(window: u32, message: u32, wp: u32, lp: u32) -> u32 {
    let raw = lp as *mut u32;
    let mut native = [0u64; 8];
    let column = matches!(message, 0x105f | 0x1060 | 0x1061);
    if column {
        let fields = unsafe { raw.cast::<[u32; 8]>().read_unaligned() };
        native[..5].copy_from_slice(&[
            u64::from(fields[0]) | u64::from(fields[1]) << 32,
            fields[2].into(),
            fields[3].into(),
            u64::from(fields[4]) | u64::from(fields[5]) << 32,
            u64::from(fields[6]) | u64::from(fields[7]) << 32,
        ]);
    } else {
        let fields = unsafe { raw.cast::<[u32; 9]>().read_unaligned() };
        native[..6].copy_from_slice(&[
            u64::from(fields[0]) | u64::from(fields[1]) << 32,
            u64::from(fields[2]) | u64::from(fields[3]) << 32,
            fields[4].into(),
            fields[5] as i32 as i64 as u64,
            u64::from(fields[6]) | u64::from(fields[7]) << 32,
            fields[8] as i32 as i64 as u64,
        ]);
    }
    let result = mead_winapi::user32::SendMessageW(
        window as usize,
        message,
        wp as usize,
        native.as_mut_ptr() as isize,
    ) as u32;
    if result != 0 && message == 0x104b {
        unsafe {
            raw.add(3).write_unaligned((native[1] >> 32) as u32);
            raw.add(8).write_unaligned(native[5] as u32);
        }
    }
    if result != 0 && message == 0x105f {
        unsafe {
            raw.add(1).write_unaligned((native[0] >> 32) as u32);
            raw.add(2).write_unaligned(native[1] as u32);
            raw.add(5).write_unaligned((native[3] >> 32) as u32);
        }
    }
    result
}
