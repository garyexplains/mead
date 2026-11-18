# mead — TODO

Short-term, actionable. Long-term direction lives in [PLAN.md](PLAN.md).

Current verified state: **36 tests green (Windows) / 42 (Linux, adds the
Linux-only shim + trace tests), clippy-clean, format-clean** — both hosts.
`calc.exe` runs to completion. DiskPart binds 119/119 and prints its banner on
Windows. **softoxide-calculator (egui/winit, 313 imports) renders and accepts a
basic mouse click on Windows**: mead creates a real host window, initializes
native D3D12/DXGI, and a host-injected native mouse click on `7` changes the
guest display from `0` to `7`. The trace confirms guest `WM_LBUTTONDOWN`/`WM_LBUTTONUP` plus
capture/release. Linux still completes startup to a visible X11 window but
cannot render this DX12-only binary; the remaining renderer decision is
specific to Linux.

---

## Now — DiskPart console startup (ladder rung 2)

- [x] Add bounded, recursive PE resource-tree parsing to `mead-pe` (integer
  IDs and named UTF-16 entries, borrowed leaf data, depth/entry limits).
- [x] Test synthetic nested resources, named entries, cycle rejection, and
  DiskPart's actual RT_VERSION resource.
- [x] Wire `GetFileVersionInfoSizeExW`, `GetFileVersionInfoExW`, and the root
  `VerQueryValueW("\\")` query to DiskPart's embedded version blob.
- [x] Verify the real version APIs return DiskPart's
  `10.0.26100.1150` `VS_FIXEDFILEINFO`.
- [x] Trace zero-character `WriteConsoleW` calls to `LoadStringW` for ID
  `0x108`; DiskPart's main executable has no RT_STRING table, only MUI
  metadata, version info, and manifest resources.
- [x] Load the matching language MUI satellite (app-local or Windows
  System32 locale path) and parse its RT_STRING blocks.
- [x] Fix `_vsnwprintf` to read the Win64 caller's homed 8-byte vararg slots
  rather than interpreting them as a SysV `va_list` structure. DiskPart's
  banner and “On computer: MEAD” now print with correct values.
- [x] Check DiskPart's first console handles: `GetStdHandle(STD_OUTPUT)`
  returns the mead stdout token, `GetFileType` returns `FILE_TYPE_CHAR`, and
  `GetConsoleMode` succeeds. These are not the version-check failure.
- [ ] **Implement the VDS COM service surface** (`CLSID_VdsLoader` /
  `IVdsServiceLoader`) or a deliberate diskless stub. DiskPart now visibly
  reports “error starting the COM services” because `CoCreateInstance`
  returns `E_NOINTERFACE`; determine the smallest fake VDS behavior that lets
  it reach its command loop and report that there are no disks.
- [ ] Trace why the current run remains active after the COM error and verify
  that redirected `exit` input is consumed once the command loop is reached.
- [ ] Pin captured console output (banner and the diskless/COM status) in a
  regression test.

## Soon — console + correctness hardening

- [ ] **Console fidelity:** proper line-input echo semantics (Windows console
  echoes typed characters), `SetConsoleTextAttribute`/cursor-position mapped
  to ANSI escapes (Linux-ready), `GetConsoleScreenBufferInfo` returning an
  80×25 model instead of zeros.
- [ ] **Delay-load resolution** in `mead-loader`: pre-resolve `.didat`
  chains like static imports (pINT enumeration, both `grAttrs` modes).
  Needed by notepad and cmd; cheap now.
- [ ] **Rust `static` mojibake cleanup:** fix the comment lines corrupted by
  the PowerShell round-trip (`â€"` artifacts) in `winapi/src/*.rs`.
- [ ] Extend the printf subset only as DiskPart's later command paths require
  it (width/precision, additional conversions, robust bounds checks).
- [ ] **Handle table in `mead-rt`** (replaces raw token comparisons in the
  console/file stubs): consistent `CloseHandle` semantics before `notepad`.

## Medium — ladder rung 3 (softoxide-calculator)

Progress through rung 3, verified on both Windows and Linux:

- [x] NT file I/O with the **real x64 signatures** — `NtReadFile`/`NtWriteFile`
  take nine args `(Handle, Event, ApcRoutine, ApcContext, IoStatusBlock,
  Buffer, Length, ByteOffset, Key)`; `NtOpenFile` nine; `NtCreateNamedPipeFile`
  sixteen. The earlier six-arg guess read the APC pointer as the buffer and the
  APC context as the length (the `n=0` writes) and stored status into the
  guest's Event field. `OBJECT_ATTRIBUTES` is now parsed, so `CONIN$`/`CONOUT$`
  map to the right stream.
- [x] `GetProcAddress` now resolves **by name against mead's table** and
  returns NULL for unknown exports. The universal 0-returning stub hijacked
  guests' optional-API thunks: winit resolves `GetTempPath2W` /
  `SetThreadDescription` with `GetProcAddress` and *tail-jumps* to the result,
  using its own internal fallback only when the resolution is null.
- [x] Implemented `GetTempPath2W` and `SetThreadDescription`.
- [x] `FlsAlloc`/`FlsSetValue`/`FlsFree`/`FlsGetValue` (Rust `thread_local!`)
  and `GetModuleHandleExW` with `FROM_ADDRESS` semantics. The guest aborts
  with "failed to register fls atexit hook" if either is wrong.
- [x] Host-backed file storage (`CreateFileW`, `ReadFile`, `WriteFile`,
  `CloseHandle`, attributes, directory enumeration) — the app opens its state
  file `SoftOxideCalculator`; an empty file in the running directory is needed
  until the storage milestone ships it.
- [x] Fixed `BY_HANDLE_FILE_INFORMATION` layout: `FILETIME` is eight bytes
  (attributes@0x00, creation@0x04, access@0x0C, write@0x14, volume@0x1C,
  size@0x20, links@0x28, index@0x2C). A four-byte FILETIME made the guest read
  `nNumberOfLinks` as a pointer and fault writing to address 1.
- [x] **ABI rule enforced in code:** every guest-facing stub is
  `extern "win64"` (SysV stubs clobber `RSI`/`RDI`, caller-saved there but
  callee-saved in Win64). Enforced by `crates/winapi/tests/abi_pins.rs`.
- [x] Trap stubs rewritten (31 bytes): `mov ecx,id; mov rax,[rsp];
  mov [abs64],rax; mov rax,handler; jmp rax`. The RIP-relative store overflowed
  a 32-bit displacement (the pool sits >4 GiB from mead's `.data`) and every
  unimplemented call faulted.
- [x] USER32 with a real **class table**: `RegisterClassExW` now records
  `{atom, name, style, wndproc}` (x64 `WNDCLASSEXW`: style@0x04, wndproc@0x08,
  class name@0x40), and `CreateWindowExW` runs the creation dispatch —
  `WM_NCCREATE`/`WM_NCCALCSIZE`/`WM_CREATE` with a `CREATESTRUCTW` whose
  `lpCreateParams` is the caller's parameter, called through a Win64 asm
  trampoline. winit fills its `InitData.window` in `WM_NCCREATE`.
- [x] `RegisterWindowMessageA/W` — stable nonzero ids in 0xC000+; winit
  asserts nonzero in `LazyMessageId::get()` (event_loop.rs:872).
- [x] `EnumDisplayMonitors` invokes the guest callback with the *native*
  argument order `(hmonitor, hdc, rect, param)` and returns `TRUE` itself;
  a `FALSE` from the callback means "stop early", not failure. The earlier
  swapped order made winit unwrap `Err(Os { code: 0 })` in monitor.rs.
- [x] Monitor geometry + `MONITORINFOEXW.szDevice` ("\\\\.\\DISPLAY1"),
  `GetSystemMetrics`, `PeekMessageW` (0), `RegisterRawInputDevices` accepted,
  `ProcessPrng` (host entropy), `LoadLibraryA/W` (+`Ex`) tokens, `Global*`,
  `QueryPerformanceFrequency`.
- [x] On-host debugging tools: crash reporter with GPR dump + guest stack
  scan; `MEAD_WATCH_RVAS` int3 watchpoints with register + memory dump and
  single-step re-arm (`mead-host::linux::arm_guest_watchpoints`).
- [x] **Linux milestone:** the guest creates and maps a real X11 window
  ("SoftOxide Calculator", 1024×768, xid 0x600001). It then exits through its
  own error path because the packaged wgpu build has no Linux backend.
- [x] **Windows renderer milestone:** the unmodified test executable creates
  a native 550×750 HWND and renders the calculator UI using host D3D12/DXGI.
  The runner installs PE static TLS in `TEB.ThreadLocalStoragePointer`
  (rather than the unrelated `TlsAlloc` slots), refreshes it after host DLL
  loads/window calls, and forwards D3D12/DXGI/DirectComposition to Windows.
- [x] **Native Windows synchronization for graphics:** event, timer and wait
  imports use real host handles on Windows, so D3D12 fence completion works;
  Linux retains the synthetic wait-object backend. Both paths are covered by
  `sync_objects.rs`.
- [x] **CRT math surface used by egui:** implemented the imported scalar
  `exp2f`, `ceilf`, `fma`, `powf`, and related double/float functions. Returning
  zero from their trap stubs caused the render path to spin.
- [x] **Windows window callbacks:** `MAKEINTRESOURCEW` cursors are forwarded
  without string-decoding their integer IDs; native window properties and
  visibility/text queries support AccessKit/winit callbacks.
- [x] **Win64→SysV shim generator** (`crates/winapi/src/shims.rs`, pinned by
  tests + an objdump-checked dump test): uniform trampolines for
  integer/handle/pointer signatures — args 1-4 shuffled rcx/rdx/r8/r9 →
  rdi/rsi/rdx/rcx, args 5-6 loaded from the caller's stack into r8/r9, args
  7-12 copied down 0x38 bytes (call stays 16-aligned). Float-classified
  signatures (mixed int/float GL) are explicitly out of scope.
- [x] **Vulkan translation layer** (`crates/winapi/src/vulkan.rs`): the guest's
  `vulkan-1.dll` resolves through `vkGetInstanceProcAddr`; custom handlers
  rewrite `vkCreateInstance` extensions (win32_surface → xlib_surface) and
  `vkCreateWin32SurfaceKHR` (HWND → host X11 window), everything else
  forwards via shims to the host `libvulkan.so.1`. (Currently unused by
  softoxide: its wgpu build is DX12-only.)
- [x] **Host X11 windows** (`crates/host/src/linux_x11.rs`): dlopen'd libX11,
  one display per process, guest top-level windows get real mapped X11
  windows, HWND→XID registry; `MessageBoxW` is a blocking console dialog so
  the window stays visible while the guest's error path waits.
- [x] **Linux milestone:** *an empty guest window appears on screen, hosted
  by mead* (title "SoftOxide Calculator", 1024×768, xid 0x600001); the Linux
  runner then exits through the guest's error path because this binary has no
  Linux wgpu backend.
- [x] **Windows renderer milestone:** the unmodified executable opens a real
  550×750 host HWND and renders the calculator through native D3D12/DXGI.
- [ ] **Linux renderer path:** the guest's wgpu build is DX12-only. Windows now
  uses the native host D3D12 stack; Linux needs either a Vulkan-enabled guest
  build or a D3D12-on-Vulkan translation layer.
- [ ] **DiskPart on Linux crashes in its COM-exit path** (guest rva `0x6C4C`,
  `mov rax,[rcx]` with a NULL global interface pointer) after printing
  "error starting the COM services". The same flow survives on Windows, so
  some earlier Windows-runner state (real host TEB/PEB or an API result)
  differs. Investigate what populates the global (guest `.data` ≈ RVA
  `0x27758`); the Windows path may exit without running that cleanup.
- [x] Windows runner supports the Linux-style diagnostic trap pool, so
  unbound imports no longer prevent guest entry.
- [ ] Broaden interactive input/accessibility coverage: the Windows native
  mouse click, guest WndProc forwarding, capture, and redraw path are verified;
  keyboard translation, raw input, IME/UIA, and other USER32 edge cases remain.
- [ ] Remaining startup/accessibility gaps include `GetSystemMenu`,
  `EnableMenuItem`, `GetMenu`, `IsIconic`, `CreateIcon`,
  `SetThreadErrorMode`, `IsThreadAFiber`, `GetSystemTimePreciseAsFileTime`,
  `SwitchToThread`, `IsProcessorFeaturePresent`,
  `CompareStringOrdinal`, `uiautomationcore!UiaLookupId`, and `CreateThread`.
- [ ] Fix `RegisterClassExW` name logging: `cbSize` currently reads 0x58
  (fine) but the class-name pointer sits at `0x40` — already fixed; pin it in
  a unit test with a synthetic WNDCLASSEXW.
- [ ] UIA/IME/DWM stubs validated against its actual call sequence.

## Medium — ladder rungs 4–5 (notepad, cmd)

- [ ] **Registry:** file-backed key/value store with Win32-API semantics
  (open/query/set/enum/delete) — clean format, no hive compat required.
- [ ] **GDI text:** `CreateFontIndirectW`/`TextOutW`/`GetTextMetricsW` over
  host font stacks (FreeType on Linux, CoreText on macOS, DirectWrite on
  Windows) or a bundled font.
- [ ] **Common dialogs via host-native pickers** (`GetOpenFileNameW` → GTK
  portal / NSOpenPanel / IFileDialog), delay-loaded from notepad.
- [ ] **Console emulation** (screen buffer, attributes, input buffer) — the
  `mead-console` design grows here for `cmd`.
- [ ] **Process model:** `CreateProcessW` → `mead` recursing into itself
  (`fork/exec` on POSIX, `CreateProcess` on Windows); argument/stdio
  inheritance; exit-code propagation. Milestone win: `mead cmd /c dir`.

## Later — Phase 2/3 (per PLAN.md)

- [ ] **Linux host execution:** `mmap` + `arch_prctl(ARCH_SET_GS)` +
  mead-built TEB/PEB; the **win64→SysV shim generator** (metadata-driven
  trampolines) — the big design item, modeled on Box64.
- [ ] **macOS host** (x64 first), then **ARM**: x86-64 interpreter core
  (Box64/FEX-style) with fully emulated GS/TEB.
- [ ] C++ exception ABI (FrameHandler3/4) for MSVC guests that actually throw.
- [ ] Extend version-resource queries beyond the root fixed-file-info block
  (StringFileInfo / VarFileInfo); add general PE resource lookups for icons
  and other resource consumers.

## Hygiene forever

- [ ] Every new import: typed stub, logged args, corpus-testable binding
  coverage (calc: 34, diskpart: 119; extend the winapi corpus test per app).
- [ ] Every milestone: a visible win recorded in `doc.md`, and corpus facts
  pinned in tests the day they're measured.
- [ ] No hand-rolled VEHs; no guest pointers to Rust statics; imports
  resolve by name with apiset aliases in one table.
