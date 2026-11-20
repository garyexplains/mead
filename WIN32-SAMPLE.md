# WIN32-SAMPLE.md — Running `testapps\win32-sample.exe` Without External Windows DLLs & Next Win32 Steps

## 1. Current State of `testapps\win32-sample.exe`

`testapps\win32-sample.exe` (`6,144` bytes, x64 PE32+, `/NODEFAULTLIB`, `/SUBSYSTEM:WINDOWS`) imports **20 functions across 2 DLLs**, and all 20 bind in `mead-winapi`:

| Imported Symbol | DLL | How `mead` Handles It Today (Windows Host) | How `mead` Handles It Today (Linux Host) |
|---|---|---|---|
| `GetStdHandle` | `KERNEL32.dll` | Pure Rust token (`mead_console::HSTD_OUTPUT`) | Pure Rust token (`mead_console::HSTD_OUTPUT`) |
| `WriteConsoleW` | `KERNEL32.dll` | Pure Rust UTF-16 → UTF-8 console writer | Pure Rust UTF-16 → UTF-8 console writer |
| `lstrlenW` | `KERNEL32.dll` | Pure Rust UTF-16 length scan | Pure Rust UTF-16 length scan |
| `GetModuleHandleW` | `KERNEL32.dll` | Pure Rust (returns mapped guest base `0x140000000`) | Pure Rust (returns mapped guest base `0x140000000`) |
| `Sleep` | `KERNEL32.dll` | Pure Rust (`std::thread::sleep`) | Pure Rust (`std::thread::sleep`) |
| `ExitProcess` | `KERNEL32.dll` | Pure Rust (`std::process::exit`) | Pure Rust (`std::process::exit`) |
| `LoadCursorW` | `USER32.dll` | Delegates to host `user32.dll` (or synthetic handle) | Pure Rust synthetic cursor handle |
| `RegisterClassExW` | `USER32.dll` | Stores in `mead` `CLASSES` + registers host `user32.dll` class with `guest_window_proc_proxy` | Pure Rust `CLASSES` table |
| `CreateWindowExW` | `USER32.dll` | Looks up `CLASSES`, calls host `user32.dll!CreateWindowExW` | Looks up `CLASSES`, creates X11 window (`libX11`), dispatches `WM_NCCREATE`/`WM_NCCALCSIZE`/`WM_CREATE` |
| `ShowWindow` | `USER32.dll` | Delegates to host `user32.dll!ShowWindow` | Maps X11 window |
| `IsWindow` | `USER32.dll` | Delegates to host `user32.dll!IsWindow` | Checks `mead` `WINDOWS` table |
| `SetWindowTextW` | `USER32.dll` | Delegates to host `user32.dll!SetWindowTextW` | Updates X11 window title |
| `SetCapture` / `ReleaseCapture` | `USER32.dll` | Delegates to host `user32.dll` | Stub (returns `0` / `1`) |
| `PeekMessageW` / `TranslateMessage` / `DispatchMessageW` | `USER32.dll` | Delegates to host `user32.dll` message queue | Pure Rust message queue: `GetMessageW` blocks while a host X11 window exists (drains `mead_host::linux_x11::poll_events()` into queued messages), `DispatchMessageW` calls the guest `lpfnWndProc` via the Win64 trampoline, `TranslateMessage` returns `1` |
| `GetMessageW` / `PostQuitMessage` / `PostMessageW` | `USER32.dll` | Delegates to host `user32.dll` | Pure Rust `MESSAGE_QUEUE` (`VecDeque<QueuedMessage>`); `PostQuitMessage` posts `WM_QUIT` with `wParam` = exit code; `GetMessageW` fills the guest `MSG` buffer (`hwnd@0x00, message@0x08, wParam@0x10, lParam@0x18, time@0x20, pt@0x28`) and returns `0` only for `WM_QUIT` |
| `DefWindowProcW` | `USER32.dll` | Delegates to host `user32.dll!DefWindowProcW` | Pure Rust default return (`0`) |
| `DestroyWindow` / `UnregisterClassW` | `USER32.dll` | Delegates to host `user32.dll` | Pure Rust: delivers `WM_DESTROY` + `WM_NCDESTROY` to the guest `lpfnWndProc` before removing the token, drops pending messages for the hwnd, destroys the X11 window |

---

## 2. How to Make `win32-sample.exe` Run Without External Windows DLLs

Notice the split in Section 1:
- **Guest import resolution is already 100% self-contained:** `mead` does **not** load `C:\Windows\System32\kernel32.dll` or `user32.dll` on behalf of the guest; the guest IAT points directly to `mead-winapi`'s Rust functions.
- **On Windows**, `mead-winapi`'s `user32.rs` currently calls the host OS `user32.dll` to put a real window on the Windows desktop.
- **To eliminate `mead-winapi`'s own reliance on Windows `user32.dll` semantics** (so `mead` owns the window state, message queue, and window procedure dispatch on every OS, and only uses a thin host display backend to show pixels and receive raw host input):

### Step 1: Move Window Class, `HWND` Table, and Message Queue Ownership into `mead-winapi`
1. Make `CLASSES` and `WINDOWS` (`crates/winapi/src/user32.rs`) unconditional across all hosts instead of `#[cfg(not(windows))]`.
2. Give every guest thread a pure-Rust `MessageQueue` (`VecDeque<GuestMsg>`) in `mead-rt` / `user32.rs` storing `{ hwnd, message, wparam, lparam, time, pt }`.
3. Implement `PostMessageW`, `PeekMessageW`, `GetMessageW`, `TranslateMessage`, `DispatchMessageW`, `PostQuitMessage`, and `DefWindowProcW` entirely in Rust:
   - `CreateWindowExW` synchronously dispatches `WM_NCCREATE`, `WM_NCCALCSIZE`, and `WM_CREATE` to the guest's `lpfnWndProc` directly from Rust.
   - `DispatchMessageW` looks up the guest `lpfnWndProc` in `WINDOWS`/`CLASSES` and calls it directly without needing host `user32.dll!DispatchMessageW`.
   - `DefWindowProcW` implements standard default handling (`WM_CLOSE` → `DestroyWindow(hwnd)`, `WM_NCCREATE` → `1`, etc.) in Rust.

### Step 2: Narrow `mead-host` to a Pure Framebuffer + Raw Event Backend
1. Define a minimal `HostWindowBackend` trait in `crates/host`:
   - `create_window(title, width, height) -> HostWindowId`
   - `set_title(id, title)`
   - `present_rgba(id, width, height, pixels: &[u32])`
   - `poll_events() -> Vec<HostEvent>` (`MouseDown`, `MouseUp`, `MouseMove`, `KeyDown`, `KeyUp`, `CloseRequested`, `Resized`)
   - `destroy_window(id)`
2. Before `PeekMessageW` / `GetMessageW` inspects the thread's `MessageQueue`, `mead-winapi` drains `mead_host::poll_events()` and translates `HostEvent`s into `WM_MOUSEMOVE`, `WM_LBUTTONDOWN`, `WM_LBUTTONUP`, `WM_KEYDOWN`, `WM_CLOSE`, and `WM_SIZE` entries in the Rust `MessageQueue`.

---

## 3. Why `win32-sample.exe` Worked — and What Fails Next

`win32-sample.exe` was carefully written to stay inside the 20 functions `mead-winapi` already implements. **Most real Win32 apps will still fail today** until the next thin slice of `USER32` / `GDI32` / `KERNEL32` is added:

| Win32 Pattern | Simplest API That Fails Today | Why It Fails in `mead` |
|---|---|---|
| **1. Standard blocking message loop** | `GetMessageW` + `PostQuitMessage` + `UpdateWindow` | Not in `mead_winapi::resolve_function` yet (`win32-sample.exe` used `PeekMessageW` + a `g_running` flag instead). |
| **2. Painting inside `WM_PAINT`** | `BeginPaint` / `FillRect` / `DrawTextW` / `TextOutW` / `EndPaint` | Unimplemented; any app that draws text or shapes in its client area hits a diagnostic trap. |
| **3. Child controls (buttons, labels, text boxes)** | `CreateWindowExW(..., L"BUTTON", ...)` | `user32::find_class` only searches guest-registered classes (`RegisterClassExW`); built-in system classes (`BUTTON`, `STATIC`, `EDIT`, `LISTBOX`) fail with `ERROR_CANNOT_FIND_WND_CLASS (1407)`. |
| **4. Default MSVC CRT startup (without `/NODEFAULTLIB`)** | `GetCommandLineW`, `IsProcessorFeaturePresent`, `InitializeCriticalSectionAndSpinCount`, `EncodePointer` | Default `wWinMainCRTStartup` imports several `KERNEL32` startup helpers that are still trap stubs. |
| **5. Menus, dialogs, and resources** | `DialogBoxParamW`, `CreateDialogParamW`, `LoadMenuW`, `MessageBoxA` | `RT_DIALOG` / `RT_MENU` templates and the Win32 dialog manager (`#32770`) are not implemented yet. |

---

## 4. Recommended Next Ladder Rungs for Win32 Apps

1. **Rung 1 — Standard "Textbook Win32" App (`testapps\win32-sample.exe`, 89 imports):**
   - `GetMessageW`, `PostQuitMessage`, `UpdateWindow`, and default MSVC CRT startup without `/NODEFAULTLIB`.
2. **Rung 2 — `WM_PAINT` + GDI Text & Shapes (`testapps\win32-paint-sample.exe`, 104 imports):**
   - `BeginPaint`, `EndPaint`, `FillRect`, `TextOutW`, `DrawTextW`, `GetStockObject`, `CreateSolidBrush`, `CreatePen`, `Rectangle`, `Ellipse`.
3. **Rung 3 — Built-in System Controls (`testapps\win32-controls-sample.exe`, 92 imports):**
   - `BUTTON`, `STATIC`, `EDIT` child controls, `WM_COMMAND`, `GetWindowTextW`, `SetWindowTextW`, `SendMessageW`.
4. **Rung 4 — Menus, Timers, Keyboard & Clipboard (`testapps\win32-menu-sample.exe`, 108 imports):**
   - `CreateMenu`, `CreatePopupMenu`, `AppendMenuW`, `SetMenu`, `SetTimer`, `KillTimer`, `OpenClipboard`, `SetClipboardData`, `GetClipboardData`.
5. **Rung 5 — `.rc` Resource Script: `RT_MENU`, `RT_DIALOG`, `RT_STRING`, `RT_ACCELERATOR` (`testapps\win32-resource-sample.exe`, 104 imports):**
   - `LoadMenuW`, `LoadStringW`, `LoadAcceleratorsW`, `TranslateAcceleratorW`, `DialogBoxParamW`, `EndDialog`, `SetDlgItemTextW`, `GetDlgItemTextW`.
6. **Rung 6 — Common Controls (`COMCTL32`) & Common Dialogs (`COMDLG32`) (`testapps\win32-comctl-sample.exe`, 104 imports):**
   - `InitCommonControlsEx`, `msctls_statusbar32`, `msctls_progress32`, `GetOpenFileNameW`, `GetSaveFileNameW`, `CommDlgExtendedError`.
7. **Rung 7 — Registry Persistence (`ADVAPI32`), Font Metrics, Offscreen `BitBlt`, & Delay-Load (`testapps\win32-registry-sample.exe`, 120 static + 1 delay import):**
   - `RegCreateKeyExW`, `RegSetValueExW`, `RegOpenKeyExW`, `RegQueryValueExW`, `RegGetValueW`, `RegDeleteValueW`, `CreateFontIndirectW`, `GetTextMetricsW`, `GetTextExtentPoint32W`, `CreateCompatibleDC`, `CreateCompatibleBitmap`, `BitBlt`, `.didat` delay-load binding.
8. **Rung 8 — Directory Explorer (`FindFirstFileW`/`FindNextFileW`) & Recursive Child Process Spawning (`CreateProcessW`) (`testapps\win32-process-sample.exe`):**
   - Enumerates the current working directory into a `LISTBOX` via `FindFirstFileW`/`FindNextFileW`/`FindClose`, queries volume metadata via `GetVolumeInformationW`, round-trips guest environment variables via `SetEnvironmentVariableW`/`GetEnvironmentVariableW`, and spawns recursive child guest processes under `mead` via `CreateProcessW` + `WaitForSingleObject` + `GetExitCodeProcess`.
9. **Rung 9 — Real Guest Multi-Threading (`CreateThread`, `_beginthreadex`, `GetExitCodeThread`, `WaitForMultipleObjects`, `PostMessageW`) (`testapps\win32-thread-sample.exe`):**
   - Spawns real host OS worker threads that inherit the guest's static TLS layout, execute guest Win64 `LPTHREAD_START_ROUTINE` / `_beginthreadex` procedures concurrently, synchronize via `CRITICAL_SECTION` and `CreateEventW`/`SetEvent`, post `WM_APP` progress notifications to the main GUI window, signal their waitable thread handles on exit for `WaitForSingleObject` / `WaitForMultipleObjects`, and report their exit codes via `GetExitCodeThread`.
10. **Rung 10 — Guest User `.dll` Loader (`IMAGE_DIRECTORY_ENTRY_EXPORT` in `mead-pe` + Recursive `LoadLibraryW` / `GetProcAddress` / `FreeLibrary` / `DllMain`) (`testapps\win32-dll-sample.exe` + `testapps\mead-plugin.dll`):**
    - Parses PE Export Directories (`IMAGE_EXPORT_DIRECTORY`: named exports, ordinal-only exports, and forwarder strings) in `mead-pe`, maps and relocates companion guest `.dll` files into executable memory on `LoadLibraryW` (or static import resolution), binds the guest `.dll`'s own IAT, registers its `.pdata`, invokes `DllMain(DLL_PROCESS_ATTACH)` and `DllMain(DLL_PROCESS_DETACH)`, and resolves both named and ordinal (`MAKEINTRESOURCEA(7)`) guest exports in `GetProcAddress`.
11. **Rung 11 — Pure-Rust Message Queue & X11 Event Pump on the Linux Host (WIN32-SAMPLE.md §2 Steps 1–2):**
    - `mead-host::linux_x11` selects `KeyPress|KeyRelease|ButtonPress|ButtonRelease|PointerMotion|Exposure|StructureNotify` input on every guest window, registers `WM_DELETE_WINDOW`, and exposes `poll_events()` returning `HostEvent`s (`CloseRequested`, `MouseDown/Up/Move`, `KeyDown/Up` with keysym→VK translation).
    - `mead-winapi`'s `user32.rs` owns a pure-Rust `MESSAGE_QUEUE` on Linux: `GetMessageW` drains X11 events, blocks (15 ms sleep loop) while a host window exists, fills the guest `MSG` buffer, and returns `0` only for `WM_QUIT`; `DispatchMessageW`/`SendMessageW` call the guest `lpfnWndProc` through the Win64 trampoline; `DestroyWindow` delivers `WM_DESTROY` + `WM_NCDESTROY`; `PostMessageW`/`PostQuitMessage` enqueue.
    - This is what makes `win32-sample.exe`'s full `WM_CLOSE` → `DestroyWindow` → `WM_DESTROY` → `PostQuitMessage` → `WM_QUIT` → clean `exit(0)` flow work on Linux (previously `GetMessageW` returned `0` instantly, leaving the guest's `MSG msg` uninitialized and sending garbage into the CRT exit path).
12. **Rung 12 — Win32 Notepad Clone (`testapps\win32-notepad-clone\main.cpp` + `win32-notepad-clone.exe`):**
    - A single-binary Notepad-like editor written against the standard `USER32`/`GDI32`/`COMDLG32` surface, used to exercise the mead sample ladder without Windows' own `notepad.exe`: menu bar (`File`/`Edit`/`Format`/`Help` via `CreateMenu`/`CreatePopupMenu`/`AppendMenuW`/`SetMenu`/`DrawMenuBar`), a multi-line `EDIT` control with `WM_CUT`/`WM_COPY`/`WM_PASTE`/`WM_CLEAR`/`EM_UNDO`/`EM_SETSEL`, a `STATIC` status bar (`Ln %d, Col %d | Sel %d chars | Wrap`), `GetOpenFileNameW`/`GetSaveFileNameW` + `CreateFileW`/`ReadFile`/`WriteFile` UTF-8 file I/O, `Word Wrap` toggling via `CheckMenuItem` + `SetWindowLongPtrW(GWL_STYLE)`, and `MessageBoxW` About.
    - Pinned binding test: `win32_notepad_clone_binds_completely` (≥ 90 imports, zero misses).

## Linux drive mappings

On its first Linux run, Mead creates `~/.mead/drives.conf` and the default
`~/.mead/C/` drive root. Edit the file to move C: or add other drive letters:

```ini
C = /mnt/mead/windows
D = ~/mead-data
```

Relative roots are resolved from the config directory. Mead creates missing
roots and reads the mappings on each launch. Set `MEAD_CONFIG_DIR` to an
absolute directory to use a separate config and drive set.

Guest DOS paths, including rooted and drive-relative paths, resolve through
the configured roots. The guest starts in the mapped equivalent of the launch
directory when available, or at `C:\\` otherwise. A host executable outside
the mappings is visible to the guest through a read-only drive using the last
available letter, starting at Z:. This gives its app-local DLLs and resources
a DOS path. The CLI also accepts installed executable paths such as
`mead run 'D:\\Apps\\Setup.exe'`.

### Drive sample

Build the sample on Linux with GCC, GNU binutils, and the Rust toolchain:

```bash
sh testapps/win32-drive-sample/build-linux.sh
./target/debug/mead run ./testapps/win32-drive-sample.exe
```

On Windows, build it by running
`testapps/win32-drive-sample/build.ps1` from PowerShell. The script uses the same Visual Studio and Windows SDK paths
as `win32-sample/build.ps1`. The program creates `C:\\MeadDriveSample\\hello.txt` and returns
status 0 when the write and close succeed. Under the default Linux mapping,
the file appears at `~/.mead/C/MeadDriveSample/hello.txt`.

### 64-bit 7-Zip installer

The native x64 installer `7z2606-x64.exe` can install into a configured
Linux guest drive. For a silent installation:

```bash
./target/debug/mead run "$HOME/Downloads/7z2606-x64.exe" /S
```

Omit `/S` to open the setup dialog on X11. The default destination is
`C:\Program Files\7-Zip`. For a different destination in a silent install,
place the quoted `/D=C:\path with spaces\7-Zip` argument last.

Verification covered the installer payload in a disposable drive, including
default and custom destinations and the X11 Install and Close buttons.
The folder browser and shell shortcuts remain unsupported.

### Linux guest registry

Mead stores Linux guest registry changes in `~/.mead/registry.dat`. Set
`MEAD_CONFIG_DIR` to use a separate registry and drive configuration. All
Mead runs using the same directory share the registry across launches.
