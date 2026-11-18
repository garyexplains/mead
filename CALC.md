# CALC.md — Running `C:\Windows\System32\calc.exe` Under `mead` Without External Windows DLLs

## 1. Ground Truth: What `C:\Windows\System32\calc.exe` Actually Is

Before writing code, we must separate the **stub launcher** in `System32` from the **calculator UI application** it activates.

### 1.1 `C:\Windows\System32\calc.exe` is a 48 KB URI launcher stub
On Windows 10 and Windows 11 (verified on this host), `C:\Windows\System32\calc.exe` and `testapps\calc.exe` are byte-for-byte identical:

- **Size:** `49,152` bytes (`SizeOfImage = 0xC000`, `EntryPoint = RVA 0x1740`, `ImageBase = 0x140000000`)
- **SHA-256:** `621BA3934AFC45C35A4EE16386F4DA30119F39FA243E8DC8FEF3491A76F829D8`
- **Imports:** `7` DLLs, `34` functions, `0` delay-load imports:
  - `SHELL32.dll` (1): `ShellExecuteW`
  - `KERNEL32.dll` (12): `GetCurrentThreadId`, `GetSystemTimeAsFileTime`, `GetTickCount`, `RtlCaptureContext`, `GetCurrentProcessId`, `RtlVirtualUnwind`, `UnhandledExceptionFilter`, `SetUnhandledExceptionFilter`, `GetCurrentProcess`, `TerminateProcess`, `QueryPerformanceCounter`, `RtlLookupFunctionEntry`
  - `msvcrt.dll` (15): `__setusermatherr`, `_initterm`, `__C_specific_handler`, `memset`, `_wcmdln`, `_fmode`, `_commode`, `__wgetmainargs`, `_exit`, `_amsg_exit`, `_XcptFilter`, `exit`, `?terminate@@YAXXZ`, `__set_app_type`, `_cexit`
  - `ADVAPI32.dll` (3): `EventSetInformation`, `EventWriteTransfer`, `EventRegister`
  - `api-ms-win-core-synch-l1-2-0.dll` (1): `Sleep`
  - `api-ms-win-core-processthreads-l1-1-0.dll` (1): `GetStartupInfoW`
  - `api-ms-win-core-libraryloader-l1-2-0.dll` (1): `GetModuleHandleW`

### 1.2 What happens today when `mead run C:\Windows\System32\calc.exe` runs
`C:\Windows\System32\calc.exe` contains **no calculator UI, no window class registration, and no math engine**. Its entire execution path is:

1. `msvcrt` CRT startup (`GetSystemTimeAsFileTime`, `GetTickCount`, `QueryPerformanceCounter`, `GetStartupInfoW`, `__set_app_type(GUI)`, `__wgetmainargs`, `_initterm`)
2. `SHELL32!ShellExecuteW(hwnd=0, verb="", file="ms-calculator:", params="", dir="", show=SW_SHOWNORMAL)`
3. `msvcrt!exit(0)`

Today, `mead` already binds all 34 imports of `C:\Windows\System32\calc.exe` to internal `mead-winapi` handlers (without loading any guest DLLs) and runs the binary to `exit(0)`. However, `crates/winapi/src/shell32.rs` deliberately refuses to delegate `ShellExecuteW("ms-calculator:")` to the host Windows shell and returns `31` (`SE_ERR_NOASSOC`), so **no calculator window opens**. (Note: `doc.md` line 15 previously described `ShellExecuteW` as delegating to the host shell, which no longer matches `shell32.rs`.)

### 1.3 What `"ms-calculator:"` resolves to on Windows 11
On Windows 11, the `ms-calculator:` URI scheme is registered to the packaged UWP app `Microsoft.WindowsCalculator` (`C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe\CalculatorApp.exe`). Dumping that package with `mead dump` / `mead summary` reveals its true dependency graph:

| Module in `Microsoft.WindowsCalculator` | Size | Imports | What it is |
|---|---:|---:|---|
| `CalculatorApp.exe` | 19.5 KB | 1 DLL / 1 fn (`CalculatorApp.dll!RHBinder__ShimExeMain`) | .NET Native bootstrapper stub |
| `CalculatorApp.dll` | 6.41 MB | 9 DLLs / 61 fns (`mrt100_app.dll` (45), `SharedLibrary.dll` (2), `clrcompression.dll` (6), WinRT `Ro*` / `HSTRING`) | Ahead-of-time compiled .NET Native UI assembly |
| `CalcViewModel.dll` | 2.11 MB | 26 DLLs / 262 fns (`vccorlib140_app.DLL` (65), `MSVCP140_APP.dll` (96), `VCRUNTIME140_APP.dll` (18), `__CxxFrameHandler4`, `CONCRT140_APP.dll`, UCRT, WinRT) | C++/CX ViewModel & CalcEngine |
| `GraphControl.dll` | 713 KB | 33 DLLs / 213 fns + 1 delay import (`d2d1.dll`, `DWrite.dll`, `d3d11.dll`, `dxgi.dll`, `vccorlib140_app.DLL`, `MSVCP140_APP.dll`, `OLEAUT32.dll`) | Direct2D/DirectWrite/D3D11 graphing control |
| `GraphingImpl.dll` | 82 KB | 12 DLLs / 31 fns (`omsautimmss.dll`, `MSVCP140_APP.dll`, `VCRUNTIME140_APP.dll`) | Math solver wrapper |
| `TraceLogging.dll` | 32 KB | 17 DLLs / 64 fns (`vccorlib140_app.DLL`, WinRT, UCRT) | Telemetry helper |
| `Windows.UI.Xaml.dll` + `.winmd` + `resources.pri` | OS/package | Activated dynamically via `RoGetActivationFactory` | UWP `CoreWindow` + XAML UI framework |

---

## 2. What "Without Using External Windows DLLs" Requires

Running `C:\Windows\System32\calc.exe` end-to-end under `mead` without external Windows DLLs has two distinct requirements:

1. **No host-shell handoff at `ShellExecuteW("ms-calculator:")`:**
   `mead` must not call the Windows host's `ShellExecuteW` to launch the OS calculator outside `mead`. Instead, `mead` must handle the `ms-calculator:` URI internally and spawn/execute the target guest calculator binary inside `mead`.
2. **No guest passthrough to `C:\Windows\System32\*.dll` or external runtime DLLs:**
   - Every static import, delay-load import, and `LoadLibrary*` / `GetProcAddress` request made by the guest must resolve to `mead`'s own Rust implementations (or guest PE modules mapped by `mead-loader`, if multi-module guest loading is explicitly disallowed/allowed by policy).
   - Specifically, `crates/winapi/src/kernel32.rs` currently has a `host_backend_module` bypass on Windows that calls the host OS `LoadLibraryA/W` and `GetProcAddress` for `d3d12.dll`, `dxgi.dll`, `d3dcompiler_47.dll`, `dxcompiler.dll`, and `dcomp.dll`. Under the strict "no external Windows DLLs" rule, guest `LoadLibrary*` must never load a Windows DLL into the guest's import graph.

Because `C:\Windows\System32\calc.exe` is only the `ms-calculator:` launcher stub, there are **three progressive milestone tracks** for what `ms-calculator:` launches inside `mead`:

- **Track A (Immediate, Self-Contained Under `mead`): `System32\calc.exe` → `ShellExecuteW("ms-calculator:")` → `mead` launches a self-contained guest calculator (`softoxide-calculator.exe`) with zero external Windows DLL passthroughs.**
- **Track B (Classic Self-Contained Windows `calc.exe`): Run pre-UWP standalone `calc.exe` (Windows 7 / 8.1 Win32 desktop `calc.exe`) purely against `mead-winapi` (GDI32/USER32/Dialog/MUI).**
- **Track C (Full Windows 11 `CalculatorApp.exe`): Run the UWP/WinRT/.NET Native `CalculatorApp.exe` target of `ms-calculator:` without external Windows DLLs.**

The steps below are organized so Track A is achieved first (providing an immediate, self-contained `mead run C:\Windows\System32\calc.exe` that opens a working calculator with no external DLLs), followed by the architectural steps for Track B and Track C.

---

## 3. Step-by-Step Implementation Plan

### Phase 1: Make `C:\Windows\System32\calc.exe` Launch a Guest Calculator via `ShellExecuteW`

Right now, `C:\Windows\System32\calc.exe` stops at `SHELL32!ShellExecuteW(file="ms-calculator:") -> 31 (SE_ERR_NOASSOC)`.

1. **Add a URI / protocol dispatch table in `mead-rt` / `mead-winapi::shell32`:**
   - Parse the `file` argument in `ShellExecuteW` (and `ShellExecuteExW` when added).
   - Recognise the `ms-calculator:` protocol URI (case-insensitive, allowing `ms-calculator:`, `ms-calculator://`, or `calc` aliases).
2. **Support recursive guest execution (or in-process child launch) in `mead-run`:**
   - Register a host-independent guest spawn callback in `mead_rt` (for example, `rt::set_uri_launcher(...)` or `rt::spawn_guest(...)`) wired by `mead-run` before entering the guest entry point.
   - When `ShellExecuteW` receives `"ms-calculator:"`, instead of calling the host OS shell, `mead` resolves the configured guest calculator binary (defaulting to `testapps/softoxide-calculator.exe` or an explicit `MEAD_CALC_APP` override) and launches it under `mead`.
   - Return `33` (`> 32`, the Win32 `HINSTANCE` success sentinel for `ShellExecuteW`) and set `LastError = 0` so `C:\Windows\System32\calc.exe` completes cleanly with `exit(0)`.
3. **Fix documentation drift in `doc.md`:**
   - Update `doc.md` so it accurately distinguishes `C:\Windows\System32\calc.exe` (the 34-import `ms-calculator:` launcher stub) from the calculator UI process it spawns.

---

### Phase 2: Eliminate External Windows DLL Passthroughs (`host_load_library_*`)

To satisfy "without using external Windows DLLs", the guest calculator launched by `calc.exe` cannot rely on `host_load_library_w("d3d12.dll")` or `host_load_library_w("dxgi.dll")` loading Microsoft's DLLs from `C:\Windows\System32`.

1. **Audit all external DLL loads during calculator execution:**
   - Static imports: already bound 100% through `mead_winapi::resolve_function` / `resolve_data` (no external DLLs are loaded for the PE import table).
   - Dynamic imports (`LoadLibraryA/W`, `LoadLibraryExA/W`, `GetProcAddress` in `crates/winapi/src/kernel32.rs`):
     - Currently on Windows, `host_backend_module()` allows `d3d12.dll`, `dxgi.dll`, `d3dcompiler_47.dll`, `dxcompiler.dll`, and `dcomp.dll` to call `host_load_library_*` and `host_get_proc_address`.
2. **Add a strict no-external-DLL mode (`--no-host-dlls` / default for self-contained runs):**
   - Disable `host_backend_module()` passthrough in `kernel32.rs` so `LoadLibrary*` never calls `host_load_library_*` for any guest request.
   - Return `mead` module tokens only for DLLs implemented inside `mead-winapi`, and resolve all `GetProcAddress` calls strictly through `mead_winapi::resolve_function`.
3. **Replace the guest's external graphics DLL dependency with a `mead`-owned software/framebuffer presentation path:**
   - **Why `softoxide-calculator.exe` currently loads `d3d12.dll`/`dxgi.dll`:** its `wgpu` renderer calls `LoadLibraryW("d3d12.dll")` and `LoadLibraryW("dxgi.dll")` at runtime.
   - **Two ways to remove external graphics DLLs:**
     - **Option 2A (`mead`-implemented COM/DXGI/D3D12 or OpenGL/GDI software rasterizer):** Implement the minimal `dxgi.dll` (`CreateDXGIFactory2`) + `d3d12.dll` (`D3D12CreateDevice`) COM vtables or `opengl32.dll` / `GDI32` `StretchDIBits` software surface inside `mead-winapi`, rasterizing into a `mead` pixel buffer and blitting to the host window backend.
     - **Option 2B (Software/GDI guest build for `ms-calculator:`):** Build or configure the guest calculator backend to present a CPU RGBA framebuffer via `GDI32!StretchDIBits` / `BitBlt` (or `UpdateLayeredWindow`), which requires only a handful of `GDI32` / `USER32` functions implemented in `mead-winapi` and **zero** external `d3d12.dll`, `dxgi.dll`, `opengl32.dll`, or `vulkan-1.dll` loads.
4. **Replace remaining Windows-host API imports in `mead-winapi` with `mead-host` primitives:**
   - Currently, `crates/winapi/src/user32.rs`, `sync.rs`, and `host.rs` on Windows use `#[link(name = "user32")]` / `#[link(name = "kernel32")]` for host windowing and wait handles, while on Linux `mead-host` uses `mmap`, futex/condvar wait objects (`sync.rs` non-Windows path), and `linux_x11.rs`.
   - Unify `sync.rs`, `storage.rs`, and `kernel32.rs` so that synchronization objects (events, mutexes, waitable timers, `WaitOnAddress`), TLS/FLS, heaps, and environment tables use `mead`'s pure-Rust runtime (`mead-rt` + `std`) on **all** platforms, leaving only the unavoidable OS syscall/display surface in `mead-host`.

---

### Phase 3: If Targeting Classic Standalone `calc.exe` (Windows 7 / 8.1 Win32 `calc.exe`)

If the goal is to copy a classic standalone Windows `calc.exe` (before Windows 10 turned `System32\calc.exe` into the `ms-calculator:` stub) and run it with zero external Windows DLLs:

1. **PE Resource & MUI Loader Completeness (`mead-pe` / `mead-winapi::resources`):**
   - Classic `calc.exe` loads its menus, dialogs, accelerators, icons, and localized strings from `RT_DIALOG`, `RT_MENU`, `RT_ACCELERATOR`, `RT_GROUP_ICON`, `RT_ICON`, and `RT_STRING` (in `calc.exe` + `calc.exe.mui`).
   - Extend `crates/winapi/src/resources.rs` beyond `RT_STRING` and `RT_VERSION` to parse `DLGTEMPLATE` / `DLGTEMPLATEEX`, `MENUTEMPLATE`, and `ACCEL` tables.
2. **Win32 Dialog Manager & Built-In Window Classes (`mead-winapi::user32` / `comctl32`):**
   - Classic `calc.exe` builds its UI out of Win32 dialogs and standard/common controls (`CreateDialogParamW`, `DialogBoxParamW`, `EndDialog`, `GetDlgItem`, `SendDlgItemMessageW`, `SetDlgItemTextW`, `IsDialogMessageW`, `TranslateAcceleratorW`).
   - Implement `mead`'s own built-in window classes in `user32.rs` (`BUTTON`, `STATIC`, `EDIT`, `#32770` dialog class) and `COMCTL32.dll` (`InitCommonControlsEx`, `CreateWindowExW` control styles, `WM_COMMAND` / `BN_CLICKED` notification dispatch) so no external `comctl32.dll` or `user32.dll` dialog manager is needed.
3. **GDI32 & GDI+ Drawing Surface (`mead-winapi::gdi32` / `gdiplus`):**
   - Implement a pure-Rust software DC/bitmap canvas in `mead` backing `BeginPaint`/`EndPaint`, `GetDC`/`ReleaseDC`, `CreateCompatibleDC`, `CreateCompatibleBitmap`, `CreateDIBSection`, `SelectObject`, `DeleteObject`, `FillRect`, `DrawTextW`, `ExtTextOutW`, `GetTextExtentPoint32W`, and `BitBlt`, plus the subset of `gdiplus.dll` flat C exports (`GdipStartup`, `GdipCreateFromHDC`, `GdipDrawImage*`, `GdipFillRectangle*`) used by Windows 7 `calc.exe`'s themed background/buttons.
4. **COM / Shell / Theme Stubs Without External DLLs:**
   - Classic `calc.exe` imports `uxtheme.dll` (`OpenThemeData`, `DrawThemeBackground`, `CloseThemeData`), `dwmapi.dll` (`DwmExtendFrameIntoClientArea`), and `ole32.dll` (`CoInitializeEx`). Provide self-contained `mead-winapi` implementations (classic fallback rendering for `uxtheme`, no-op composition for `dwmapi`) so no host DLL is touched.

---

### Phase 4: If Targeting Windows 11's Actual `CalculatorApp.exe` (UWP / WinRT / .NET Native)

If the goal is to make `C:\Windows\System32\calc.exe` launch Windows 11's packaged `CalculatorApp.exe` (`Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe`) and run *that* binary inside `mead` without external Windows DLLs, the scope expands from a single PE loader to a multi-module UWP / WinRT / .NET Native runtime. Based on the `mead dump` measurements in Section 1.3, this would require:

1. **Multi-DLL PE Loader in `mead-loader`:**
   - `CalculatorApp.exe` immediately imports `CalculatorApp.dll!RHBinder__ShimExeMain`.
   - `mead-loader` must map multiple guest `.dll` images (`CalculatorApp.dll`, `CalcViewModel.dll`, `GraphControl.dll`, `GraphingImpl.dll`, `TraceLogging.dll`, `omsautimmss.dll`) into the same guest address space, relocate each image (all default to `ImageBase = 0x180000000`), resolve cross-DLL export tables (`DataDirs: Export`), run per-DLL TLS setup and `DllMain(DLL_PROCESS_ATTACH)`, and resolve delay-load imports (`.didat` in `GraphControl.dll`).
2. **Replacing or Bundling the Language Runtimes (`mrt100_app.dll`, `SharedLibrary.dll`, `vccorlib140_app.DLL`, `MSVCP140_APP.dll`, `VCRUNTIME140_APP.dll`):**
   - `CalculatorApp.dll` is compiled with **.NET Native** and imports 45 internal runtime helpers (`RhpNewFast`, `RhpAssignRefEDX`, `RhpReversePInvoke`, `RhTypeCast_*`, `RhpWaitForGC`, etc.) from `mrt100_app.dll` plus `SharedLibrary.dll`.
   - `CalcViewModel.dll` and `GraphControl.dll` import **65 C++/CX runtime symbols** from `vccorlib140_app.DLL`, **96 C++ STL/PPL symbols** from `MSVCP140_APP.dll`, **18 symbols** from `VCRUNTIME140_APP.dll`, and `__CxxFrameHandler4` from `VCRUNTIME140_1_APP.dll` (requiring real MSVC FH4 C++ exception unwinding, since C++/CX and CalcEngine use exceptions for control flow).
   - Without loading external Windows/UWP framework package DLLs, `mead` would have to implement the `mrt100_app` GC/type-system ABI, `vccorlib140_app` `Platform::Object^` / `HSTRING` / `IActivationFactory` ABI, `MSVCP140_APP` locales/streams/PPL tasks, and FH4 unwinding in Rust.
3. **WinRT Base Services (`combase.dll` / `api-ms-win-core-winrt-*`):**
   - Implement `RoInitialize`, `RoGetActivationFactory`, `RoActivateInstance`, `RoOriginateError`, `RoOriginateLanguageException`, `RoGetBufferMarshaler`, and the `HSTRING` family (`WindowsCreateString`, `WindowsCreateStringReference`, `WindowsDuplicateString`, `WindowsDeleteString`, `WindowsGetStringRawBuffer`, `WindowsGetStringLen`, `WindowsCompareStringOrdinal`, `WindowsConcatString`, `WindowsIsStringEmpty`).
   - Parse `.winmd` (ECMA-335 metadata) files (`CalculatorApp.ViewModel.winmd`, `GraphControl.winmd`, `Microsoft.UI.Xaml.winmd`) and `AppxManifest.xml` `<ActivatableClass>` tables to map runtime class names (e.g. `"CalculatorApp.App"`, `"Windows.UI.Xaml.Application"`) to their `DllGetActivationFactory` exports.
4. **UWP Application Model & `Windows.UI.Xaml` Replacement:**
   - `CalculatorApp` is a UWP XAML tree (`Windows.UI.Xaml.Application`, `CoreApplication`, `CoreWindow`, `Frame`, `Page`, `Grid`, `Button`, `TextBlock`, `VisualStateManager`, data binding to `CalcViewModel`, and `resources.pri` resource lookup via `Windows.ApplicationModel.Resources.Core`).
   - Running it without Windows's `Windows.UI.Xaml.dll` and `TwinUI` DLLs requires a clean-room implementation of the `Windows.UI.Xaml.*` WinRT activation factories, layout/styling engine, and `resources.pri` parser.

---

## 4. Recommended Execution Order (Actionable Checklist)

To get `mead run C:\Windows\System32\calc.exe` working end-to-end without external Windows DLLs in the shortest, most verifiable sequence:

- [ ] **Step 1 — Wire `ShellExecuteW("ms-calculator:")` inside `mead`:**
  Intercept `"ms-calculator:"` in `crates/winapi/src/shell32.rs` and spawn `mead`'s self-contained guest calculator process instead of returning `SE_ERR_NOASSOC` or calling the host shell.
- [ ] **Step 2 — Add `--no-host-dlls` enforcement in `mead-winapi`:**
  Turn off `host_backend_module` passthrough (`host_load_library_*` / `host_get_proc_address`) in `crates/winapi/src/kernel32.rs` and add an automated test asserting that running `calc.exe` performs zero `host_load_library_*` calls.
- [ ] **Step 3 — Provide a zero-external-DLL render path for the guest calculator:**
  Either implement a `GDI32!StretchDIBits` / software-rasterized surface in `mead-winapi` or build the guest calculator's `wgpu`/software presenter against `mead`'s internal framebuffer API so no host `d3d12.dll` or `dxgi.dll` is loaded.
- [ ] **Step 4 — Move remaining Windows-host `user32` / `kernel32` sync & state into `mead-rt` / `mead-host`:**
  Use `mead`'s pure-Rust wait-object table (`crates/winapi/src/sync.rs` non-Windows implementation) and internal handle/class state on Windows as well as Linux, isolating the host OS to raw window/surface display in `mead-host`.
- [ ] **Step 5 — Decide between Classic Win32 `calc.exe` (Phase 3) vs. UWP `CalculatorApp.exe` (Phase 4) for the next corpus rung:**
  - If the goal is a Microsoft-shipped `calc.exe` binary without UWP/.NET Native, add a Windows 7/8.1 standalone Win32 `calc.exe` to `testapps/` and implement the Phase 3 Dialog/GDI/MUI surface (~300 imports, single EXE).
  - If the goal is Windows 11's UWP `CalculatorApp.exe`, start Phase 4.1 by adding PE Export Directory parsing and multi-DLL loading (`CalculatorApp.exe` → `CalculatorApp.dll` + `CalcViewModel.dll`) to `mead-pe` and `mead-loader`.
