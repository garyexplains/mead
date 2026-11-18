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
| `PeekMessageW` / `TranslateMessage` / `DispatchMessageW` | `USER32.dll` | Delegates to host `user32.dll` message queue | Stub (`PeekMessageW` currently returns `0` on Linux; X11 event translation pending) |
| `DefWindowProcW` | `USER32.dll` | Delegates to host `user32.dll!DefWindowProcW` | Pure Rust default return (`0`) |
| `DestroyWindow` / `UnregisterClassW` | `USER32.dll` | Delegates to host `user32.dll` | Pure Rust table removal / X11 destroy |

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

1. **Rung 1 — Standard "Textbook Win32" App (`GetMessageW` + `PostQuitMessage` + `UpdateWindow` + default MSVC CRT):**
   - Implement `GetMessageW`, `PostQuitMessage`, `UpdateWindow`, and the remaining default MSVC CRT startup imports (`GetCommandLineW`, `GetCommandLineA`, `IsProcessorFeaturePresent`, `InitializeCriticalSectionAndSpinCount`, `DeleteCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`) so any standard C/C++ Win32 program compiled with default `cl.exe main.cpp user32.lib` runs without `/NODEFAULTLIB`.
2. **Rung 2 — `WM_PAINT` + GDI Text & Shapes (`BeginPaint`, `EndPaint`, `FillRect`, `TextOutW`, `DrawTextW`, `GetStockObject`):**
   - Let the sample window draw its click history and instructions directly onto its client area canvas.
3. **Rung 3 — Built-in System Controls (`BUTTON`, `STATIC`, `EDIT`) + `WM_COMMAND`:**
   - Pre-register built-in classes (`BUTTON`, `STATIC`, `EDIT`) in `user32::find_class` so a Win32 calculator or form with child buttons (`0`–`9`, `+`, `-`, `=`, `C`) and a static/edit display works under `mead`.
