# mead

A runtime environment that runs Windows applications on any OS by implementing
their imported Win32 surface instead of handing the guest process to the host
OS. Native host display and graphics APIs can sit behind that surface where
needed. Like Wine's mission, done as a clean room, starting from one ground
truth: *the import table is the contract*.

## Status

The project target suite lives in `testapps/`:

| App | What it proves / unlocks |
|---|---|
| `calc.exe` (34 imports) | ✅ **runs today** — `mead run testapps\calc.exe` executes the guest to completion: entry → CRT startup → `ShellExecuteW("ms-calculator:")` → `exit(0)`. The `ShellExecuteW` trap delegates to the host shell, so **the Windows Calculator window opens on screen, launched on behalf of the guest** |
| `diskpart.exe` (console, msvcrt C++, 119 imports) | ✅ **runs to interactive `DISKPART>` loop** — binds all 119 imports; parses its `RT_VERSION` and MUI string satellite; prints the version/copyright/computer banner; and emulates a diskless VDS COM service (`CLSID_VdsLoader` → `IVdsServiceLoader::LoadService` → `IVdsService` → `IEnumVdsObject::Next` returning `S_FALSE`) |
| `softoxide-calculator.exe` (Rust/egui, 313 imports) | ✅ **renders and accepts basic mouse input on Windows** — full startup, native host HWND, D3D12 device, egui textures, and a live 550×750 calculator window. A host-injected native mouse click on `7` changed the guest display from `0` to `7`; the trace confirmed guest `WM_LBUTTONDOWN`/`WM_LBUTTONUP` and capture/release. Linux still reaches an empty X11 window, then exits because this binary is DX12-only. Next: Linux renderer path and broader input/accessibility APIs |
| `notepad.exe` (GDI/dialogs/registry, 315+25 imports) | ✅ **runs and opens files on Windows** — binds all 315 static imports (including `COMCTL32` and `shcore` ordinals) and all 25 delay-load imports; loads `RT_STRING`, `RT_MENU`, `RT_DIALOG`, and `RT_ACCELERATOR` from `notepad.exe.mui`; opens a live interactive Notepad window with menu bar, status bar, and full file rendering (`mead run testapps\notepad.exe WIN32-SAMPLE.md`) |
| `cmd.exe` (process spawning, 286+19 imports) | ✅ **runs built-in commands (`dir`, `echo`, `ver`, etc.) and spawns child processes on Windows** — binds all 286 static imports and all 19 delay-load imports (including `ext-ms-win-cmd-util-l1-1-0.dll` and `Wldp.dll` ordinals); parses `RT_MESSAGETABLE` from `cmd.exe.mui`; enumerates directories via `FindFirstFileExW`/`FindNextFileW` (`mead run testapps\cmd.exe /c dir`); and delegates `CreateProcessW` recursively to `mead` |

## Layout

```
crates/
  pe/        pure, dependency-free PE parser (sections, imports, delay imports,
             relocations, TLS, bounded resource trees) — corpus-tested
  loader/    static loader: map sections at a base, apply relocations
  rt/        runtime core: guest arena (stable+writable allocations), guest
             argv/globals, exit plumbing
  winapi/    typed stubs for calc and diskpart surfaces, including version
             APIs backed by the guest's parsed RT_VERSION data
  mead-run/  CLI: mead dump / verify / summary / run
```

## Commands

```powershell
cargo run -p mead-run -- run .\testapps\calc.exe        # execute the guest (Windows x64 host)
cargo run -p mead-run -- verify .\testapps\calc.exe     # dry-run loader: mapping + relocation math
cargo run -p mead-run -- dump .\testapps\notepad.exe    # full PE report
cargo run -p mead-run -- summary .\testapps\*.exe       # one line per image
cargo test                                              # workspace test suite
```

## Lessons encoded in the code

* **Data exports ≠ function exports.** Slots for `_commode`/`_fmode`/`_wcmdln`
  must receive *pointers to writable storage* (the guest writes through them).
  Binding the accessor function's address instead points the guest's store into
  our `.text` — a real crash with a beautiful register dump.
* **Rust `static` interiors can be read-only** (`_COMMODE` lived in `.rdata`);
  guest-visible mutable globals must come from the arena.
* **Don't register clever VEHs to debug crashes** — a VEH that runs on a
  smashed stack recurses into itself and becomes the crash. Use `cdb`
  (`sxd av; g; .ecxr; k`) + the Windows Event Log (module `unknown` + offset =
  guest fault, because manually-mapped images are off the loader module list).
* **Every guest stub is `extern "win64"`.** `extern "system"` compiles to SysV
  on Linux, where `RSI`/`RDI` are caller-saved; Win64 treats them as
  callee-saved — a SysV stub silently corrupts the guest's frame mid-call.
  Enforced by `crates/winapi/tests/abi_pins.rs`.
* **Guest struct layouts are the contract too.** `BY_HANDLE_FILE_INFORMATION`
  stores `FILETIME` as *eight* bytes: attributes@0x00, creation@0x04,
  access@0x0C, write@0x14, volume@0x1C, size@0x20, links@0x28, index@0x2C.
  A four-byte FILETIME made the guest read `nNumberOfLinks` as a pointer.
* **Trampolines that store call-site data must use absolute addressing**
  (`48 A3`), not RIP-relative arithmetic: the trap pool can sit more than 4 GiB
  from mead's `.data`, beyond a 32-bit displacement.
* **Rust std on Windows reads TEB+0x68 (PEB), TEB+0x58 (TLS slots), TEB+0x28
  (stack cookie), PEB+0x10 (image base)** — get any offset wrong and the guest
  follows garbage pointers; and `GetModuleHandleExW(FROM_ADDRESS)` must answer
  with the module base for addresses inside the image, or std aborts with
  "failed to register fls atexit hook".
* **NT APIs are 9/16-argument contracts.** `NtReadFile`/`NtWriteFile` take
  `(Handle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length,
  ByteOffset, Key)`; guessing a shorter layout reads the APC pointer as the
  buffer and the APC context as the length. `OBJECT_ATTRIBUTES` →
  `UNICODE_STRING` is how you tell `CONIN$` from `CONOUT$`.
* **`GetProcAddress` must return NULL for exports mead does not implement.**
  Guests probe optional new APIs (`GetTempPath2W`, `SetThreadDescription`)
  with a thunk that tail-jumps to the resolution and only falls back to an
  internal implementation when the resolution is null — a live nonzero stub
  silently replaces the guest's own good fallback with a 0-returner.
* **Callback argument orders come from the native signature.**
  `EnumDisplayMonitors`' `MONITORENUMPROC` is `(hmonitor, hdc, rect, param)`;
  passing them swapped gave winit `MonitorHandle(0)` and an unwrap panic with
  `Err(Os { code: 0 })` — and the API's own return is `TRUE` even when the
  callback returns `FALSE` to stop early.
* **`WNDCLASSEXW` on x64:** style@0x04, wndproc@0x08, class name@0x40
  (MSVC alignment pads cbSize+style into the first 8 bytes).
* **Window creation dispatch:** `CreateWindowExW` must send
  `WM_NCCREATE`/`WM_NCCALCSIZE`/`WM_CREATE` with a `CREATESTRUCTW`
  (`lpCreateParams` first) to the class's window proc — winit populates its
  `InitData.window` in `WM_NCCREATE` and unwraps it right after.
* On Linux, **watchpoints** (`MEAD_WATCH_RVAS`) and the crash reporter (GPR
  dump + guest stack scan) are the debugger — guest frames appear as RVAs and
  `mov qword [rsi], 1` decodes straight from the image; winit source from the
  local cargo registry (`~/.cargo/registry/.../winit-0.30.13`) settles panic
  line numbers exactly.
* The guest runs the **synthesized TEB/PEB** on Linux via `arch_prctl`
  (GS base); on Windows it uses the host TEB for now.

## Debug helpers (`tools/`)

`analyze-exe.ps1`, `analyze-delay.ps1`, `dump-iat.ps1`, `hex-rva.ps1`,
`scan-calls.ps1` — throwaway forensic scripts from the debugging session that
preceded the working run.
