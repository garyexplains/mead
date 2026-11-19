# DOSBOX.md — Running `C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe` Under `mead`

## 1. Executive Summary & Directory Inventory

Inspection of `C:\Program Files (x86)\DOSBox-0.74-3\` shows the standard Windows distribution of **DOSBox 0.74-3**:

| File | Role | Binary Architecture |
|---|---|---|
| `DOSBox.exe` | Main DOSBox emulator executable (CPU core, DOS kernel/shell, VGA/SVGA, SoundBlaster/AdLib/GUS, INT 10h/21h/33h) | **32-bit `PE32` (`IMAGE_FILE_MACHINE_I386 = 0x014C`)**, MinGW/GCC C++ build (`ImageBase = 0x00400000`) |
| `SDL.dll` | Simple DirectMedia Layer 1.2 runtime (window creation, framebuffer blit, keyboard/mouse input, audio ring buffer, timers, threads) | **32-bit `PE32` (`i386`)** |
| `SDL_net.dll` | SDL_net 1.2 runtime (TCP/UDP socket wrapper for DOSBox IPX and serial modem emulation) | **32-bit `PE32` (`i386`)** |
| `Video Codec\zmbv.dll` | Zip Motion Blocks Video codec (VFW capture codec for Ctrl+Alt+F5 AVI recording) | **32-bit `PE32` (`i386`)** |
| `DOSBox 0.74-3 Options.bat` | Launches `DOSBox.exe -editconf notepad.exe` to edit `%LOCALAPPDATA%\DOSBox\dosbox-0.74-3.conf` | Batch script |

---

## 2. Why `DOSBox.exe` Cannot Run Under `mead` Yet (The 5 Blockers)

While `mead-pe` already parses 32-bit `PE32` images (`0x10B` magic, 4-byte import thunks, `HIGHLOW` relocations) and `mead-winapi` (as of Win32 Rung 10) can recursively map companion guest `.dll`s (`SDL.dll` and `SDL_net.dll`) and resolve their `IMAGE_DIRECTORY_ENTRY_EXPORT` tables, running `C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe` requires closing **five concrete gaps**:

### Blocker 1: 32-Bit `PE32` (`i386`) Execution in a 64-Bit `mead` Host Process
- **The Problem:** `DOSBox.exe`, `SDL.dll`, and `SDL_net.dll` in `C:\Program Files (x86)\DOSBox-0.74-3\` are **32-bit x86 (`i386`)** binaries, whereas `mead` is a 64-bit (`x86_64`) process whose runner jumps directly to guest code in 64-bit long mode (`CS = 0x33`) and writes 8-byte pointers into 8-byte PE32+ IAT slots.
- **Two Implementation Options:**
  1. **Option 1A — Native 32-Bit Compatibility Mode (`CS = 0x23`) + Low-4GiB Arena + 32↔64 Thunk Trampolines (Runs the unmodified `C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe` binary):**
     - Map `PE32` images (`is_pe32plus == false`) and all guest arena/heap allocations below 4 GiB (`< 0x7FFF_0000`) so every pointer fits in 32 bits (`u32`).
     - In `mead_winapi::bind_image`, write **4-byte IAT slots** (`lib.iat_rva + (i as u32) * 4`) when `!img.optional.is_pe32plus` instead of 8-byte slots.
     - Generate per-import 32-bit `stdcall`/`cdecl` → 64-bit `extern "win64"` far-call trampolines (`ljmp 0x33:...` / `lretf`) that load 32-bit stack arguments (`[esp+4]`, `[esp+8]`, `[esp+12]`, `[esp+16]`) into `rcx`, `rdx`, `r8`, `r9`, switch `CS` from `0x23` (32-bit compatibility mode) to `0x33` (64-bit long mode), align `rsp` to 16 bytes, call the existing `mead-winapi` handler, and pop `N*4` bytes on return for `stdcall` imports.
     - Provide a 32-bit TEB descriptor (`fs:[0x18]` self-pointer, `fs:[0x00]` SEH chain head, `fs:[0x04]` stack base, `fs:[0x08]` stack limit).
  2. **Option 1B — Bypass `SDL.dll` / `SDL_net.dll` at the Import Boundary (High-Leverage Shortcut):**
     - Notice that `DOSBox.exe` does almost all of its OS interaction through `SDL.dll` (~65 functions) and `MSVCRT.dll`!
     - If `mead-winapi` provides a native `SDL.dll` and `SDL_net.dll` module translation layer (just like `kernel32.dll` and `user32.dll`), `mead` doesn't even have to execute the 32-bit DirectX/WinMM internals of `SDL.dll`—`SDL_SetVideoMode`, `SDL_Flip`, `SDL_PollEvent`, and `SDL_OpenAudio` can be handled directly by `mead-winapi` in Rust!
  3. **Option 1C — 64-Bit (`PE32+` x64) DOSBox Build:**
     - If compiled as 64-bit `PE32+` with MSVC/MinGW-w64, Blocker 1 disappears completely and only Blockers 2–5 below remain.

---

### Blocker 2: `WINMM.dll` Multimedia Timer, Audio (`waveOut*`), and MIDI (`midiOut*`) Surface
Both `DOSBox.exe` (directly for MPU-401 MIDI, CD audio, and joystick polling) and `SDL.dll` (for `SDL_GetTicks`, `SDL_Delay`, and the `waveout` audio driver) import `WINMM.dll`, which is not yet in `mead-winapi`:

| `WINMM.dll` Category | Imported Functions | Required `mead-winapi` Implementation |
|---|---|---|
| **High-Res Timers** | `timeGetTime`, `timeBeginPeriod`, `timeEndPeriod`, `timeSetEvent`, `timeKillEvent` | `timeGetTime()` returns milliseconds elapsed since process start (same clock as `GetTickCount`); `timeBeginPeriod`/`timeEndPeriod` return `TIMERR_NOERROR (0)`. |
| **Waveform Audio (`waveOut`)** | `waveOutGetNumDevs`, `waveOutGetDevCapsA`, `waveOutOpen`, `waveOutPrepareHeader`, `waveOutWrite`, `waveOutUnprepareHeader`, `waveOutReset`, `waveOutClose` | For initial bring-up: `waveOutOpen` creates a pacing thread/timer that marks `WAVEHDR.dwFlags |= WHDR_DONE (1)` and signals the callback/event at the requested sample rate (`44100 Hz`) so DOSBox's SoundBlaster DMA mixer advances without hanging; for audible output, pipe PCM buffers to WASAPI / host audio. |
| **General MIDI (`midiOut`)** | `midiOutGetNumDevs`, `midiOutGetDevCapsA`, `midiOutOpen`, `midiOutShortMsg`, `midiOutLongMsg`, `midiOutPrepareHeader`, `midiOutUnprepareHeader`, `midiOutReset`, `midiOutClose` | Return `0` devices from `midiOutGetNumDevs()` (or accept `midiOutOpen` with a no-op handle returning `MMSYSERR_NOERROR = 0`). |
| **Joystick & MCI CD-ROM** | `joyGetNumDevs`, `joyGetPosEx`, `joyGetDevCapsA`, `mciSendCommandA`, `mciGetErrorStringA` | `joyGetNumDevs() -> 0`; `mciSendCommandA() -> MMSYSERR_NODRIVER (6)`. |

---

### Blocker 3: `SDL.dll` (1.2) Video Backend (`windib` GDI `CreateDIBSection` vs `ddraw.dll` / `opengl32.dll`)
When `SDL_Init(SDL_INIT_VIDEO)` runs inside `SDL.dll` on Windows:
1. By default, SDL 1.2 tries to load `ddraw.dll` (`DirectDrawCreate`) for the `windx5` video driver.
2. If `LoadLibraryA("ddraw.dll")` returns `0` (`NULL`) **or** if `SDL_VIDEODRIVER=windib` is set in the environment (`GUEST_ENV`), SDL 1.2 automatically falls back to its pure Win32 GDI **`windib`** driver!
3. **What the `windib` GDI path in `SDL.dll` calls (and what `mead-winapi` still needs for it):**
   - `CreateDIBSection(hdc, pbmi, usage, &ppvBits, hSection, offset)` — **critical!** SDL 1.2 allocates the software framebuffer (`640×400` or `640×480` 8/16/32-bpp) via `CreateDIBSection`, lets DOSBox render pixels directly into `*ppvBits`, and blits it to the window `HDC` on `SDL_Flip` / `SDL_UpdateRects` via `BitBlt` or `StretchBlt`.
   - `StretchBlt`, `SetDIBColorTable`, `GetDIBColorTable`, `CreatePalette`, `SelectPalette`, `RealizePalette`, `GetSystemPaletteEntries`, `GetDeviceCaps(hdc, BITSPIXEL | PLANES | RASTERCAPS)`.
   - `USER32.dll` input & cursor calls used by SDL 1.2:
     - `ShowCursor`, `SetCursorPos`, `ClipCursor`, `GetCursorPos`, `GetKeyState`, `GetAsyncKeyState`, `GetKeyboardState`, `ToAscii`, `MapVirtualKeyA`, `TrackMouseEvent`.
     - ANSI window APIs (`RegisterClassA`, `CreateWindowExA`, `DefWindowProcA`, `PeekMessageA`, `GetMessageA`, `DispatchMessageA`, `SetWindowTextA`, `SetWindowLongA`, `GetWindowLongA`, `LoadIconA`, `LoadCursorA`, `SystemParametersInfoA`).
4. **Optional OpenGL Output (`output=opengl` in `dosbox.conf`):**
   - DOSBox defaults to `output=surface` (pure 2D `CreateDIBSection` + `BitBlt`), so **`OPENGL32.dll` is not required for default `output=surface` startup**.
   - However, because `DOSBox.exe` statically imports `OPENGL32.dll` (`glBindTexture`, `glTexImage2D`, `glTexSubImage2D`, `glBegin`, `glEnd`, `glVertex2f`, `glTexCoord2f`, `glViewport`, `glOrtho`, `wglCreateContext`, `wglMakeCurrent`, etc.), those ~25 `OPENGL32.dll` symbols must be bound in `mead-winapi` (either as no-op stubs when `output=surface` is active, or forwarded to host `opengl32.dll`).

---

### Blocker 4: ANSI (`*A`) Filesystem, Shell Folder, and MinGW `MSVCRT.dll` Surface
Unlike `notepad.exe` and `cmd.exe` (which are pure Unicode `*W` executables), `DOSBox.exe` is an **ANSI/MBCS (`*A`)** C++ application compiled with MinGW GCC:
1. **ANSI Kernel32 Filesystem & Environment Surface:**
   - `FindFirstFileA`, `FindNextFileA` (converting `WIN32_FIND_DATAW` → 320-byte `WIN32_FIND_DATAA`), `GetFileAttributesA`, `SetFileAttributesA`, `CreateFileA`, `DeleteFileA`, `MoveFileA`, `CreateDirectoryA`, `RemoveDirectoryA`, `GetCurrentDirectoryA`, `SetCurrentDirectoryA`, `GetFullPathNameA`, `GetDriveTypeA`, `GetDiskFreeSpaceA`, `GetLogicalDrives`, `GetLogicalDriveStringsA`, `GetTempPathA`, `GetEnvironmentVariableA`, `SetEnvironmentVariableA`, `GetVersionExA`, `CreateProcessA`.
   - `AllocConsole`, `FreeConsole`, `SetConsoleTitleA`, `SetConsoleCtrlHandler`.
   - Dynamic TLS APIs: `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `TlsFree` (used by MinGW's `__mingwthr_key_dtor` thread-safe exception/errno runtime!).
2. **`SHELL32.dll` Config Path Discovery:**
   - `SHGetSpecialFolderPathA` / `SHGetFolderPathA(NULL, CSIDL_LOCAL_APPDATA (0x001C), NULL, 0, path)` — DOSBox calls this at startup to locate or create `C:\Users\<user>\AppData\Local\DOSBox\dosbox-0.74-3.conf`.
3. **MinGW `MSVCRT.dll` File & POSIX-Style CRT Surface:**
   - Standard C `FILE*` I/O backed by real host files (`fopen`, `freopen`, `fread`, `fwrite`, `fseek`, `ftell`, `feof`, `ferror`, `clearerr`, `fclose`, `fflush`, `fgets`, `fputs`, `fgetc`, `fputc`, `ungetc`, `fprintf`, `vfprintf`, `sprintf`, `vsprintf`, `_snprintf`, `_vsnprintf`, `sscanf`).
   - Low-level CRT POSIX descriptors (`_open`, `_close`, `_read`, `_write`, `_lseek`, `_lseeki64`, `_tell`, `_telli64`, `_stat`, `_stati64`, `_fstat`, `_fstati64`, `_access`, `_mkdir`, `_rmdir`, `_unlink`, `_getcwd`, `_chdir`, `_findfirst`, `_findnext`, `_findclose`, `_fileno`, `_setmode`).
   - MinGW startup & globals (`__getmainargs`, `__p__environ`, `__p__fmode`, `_iob`, `_pctype`, `__mb_cur_max`, `atexit`, `_onexit`, `signal`, `abort`, `getenv`, `putenv`, `bsearch`, `strtod`, `strtol`, `strtoul`, `strchr`, `strrchr`, `strstr`, `strpbrk`, `strncmp`, `_stricmp`, `_strnicmp`, `strncpy`, `strcat`, `strerror`).

---

### Blocker 5: `WS2_32.dll` / `WSOCK32.dll` (Imported by `SDL_net.dll`)
`DOSBox.exe` imports `SDL_net.dll`, and `SDL_net.dll` statically imports `WS2_32.dll` (or `WSOCK32.dll`). Even when IPX/modem networking is disabled in `dosbox.conf`, `SDL_net.dll`'s import table must bind at load time:
- `WSAStartup`, `WSACleanup`, `WSAGetLastError`, `WSASetLastError`
- `socket`, `closesocket`, `bind`, `listen`, `accept`, `connect`, `send`, `recv`, `sendto`, `recvfrom`, `select`, `ioctlsocket`, `setsockopt`, `getsockopt`
- `gethostbyname`, `gethostbyaddr`, `gethostname`, `inet_addr`, `inet_ntoa`, `htons`, `htonl`, `ntohs`, `ntohl`, `__WSAFDIsSet`.

---

## 3. Recommended Ladder Plan to Get `DOSBox.exe` Working

To bring up `DOSBox.exe` incrementally with verifiable milestones at each rung:

### Step 1 — Dump & Pin the Exact Import Surfaces (`mead dump`)
Run `mead dump` on all three binaries in `C:\Program Files (x86)\DOSBox-0.74-3\`:
```powershell
.\target\debug\mead.exe dump "C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe"
.\target\debug\mead.exe dump "C:\Program Files (x86)\DOSBox-0.74-3\SDL.dll"
.\target\debug\mead.exe dump "C:\Program Files (x86)\DOSBox-0.74-3\SDL_net.dll"
```
This gives the exact static import list for `DOSBox.exe`, `SDL.dll`, and `SDL_net.dll`.

### Step 2 — Choose the 32-Bit vs 64-Bit Execution Path
- **Fastest path to DOSBox running on `mead` (64-bit PE32+ build of DOSBox 0.74-3):**
  - Compile DOSBox 0.74-3 + SDL 1.2 as x64 `PE32+` with `cl.exe` or `x86_64-w64-mingw32-g++`, keeping `mead` 100% in 64-bit native mode.
- **Unmodified 32-bit binary path (`C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe`):**
  - Implement 32-bit `PE32` 4-byte IAT binding + low-4GiB arena allocation + `CS=0x23` ↔ `CS=0x33` compatibility-mode call thunks in `mead-run` / `mead-winapi`.

### Step 3 — Implement the 4 Missing API Surfaces in `mead-winapi`
1. **Rung D1 — Dynamic TLS (`TlsAlloc`/`TlsGetValue`/`TlsSetValue`/`TlsFree`) + ANSI Filesystem & `MSVCRT` `FILE*` I/O:**
   - Implement real host-file-backed `fopen`/`fread`/`fwrite`/`fseek`/`ftell`/`fclose`/`fgets`/`fprintf` and `_open`/`_read`/`_write`/`_stat` in `msvcrt.rs`, plus `FindFirstFileA`/`FindNextFileA`/`GetFileAttributesA`/`SHGetSpecialFolderPathA` so DOSBox can generate and parse `dosbox-0.74-3.conf` and mount host directories (`MOUNT C C:\...`).
2. **Rung D2 — `CreateDIBSection` + ANSI `USER32` Window/Input Loop (`RegisterClassA`, `CreateWindowExA`, `PeekMessageA`, `GetKeyboardState`, `ShowCursor`):**
   - Implement `CreateDIBSection` in `user32.rs` (allocating a real host DIB section and returning both the `HBITMAP` and the guest-writable `*ppvBits` pixel pointer) and pre-set `SDL_VIDEODRIVER=windib` in `GUEST_ENV` so `SDL.dll` renders DOSBox's `640×400` VGA screen and `Z:\>` prompt directly through `BitBlt` / `StretchBlt`.
3. **Rung D3 — `WINMM.dll` (`timeGetTime`, `waveOut*`, `midiOut*`, `joy*`) & `OPENGL32.dll` Stubs:**
   - Add `crates/winapi/src/winmm.rs` and `crates/winapi/src/opengl32.rs` so all multimedia timer, audio callback pacing, and OpenGL imports bind with `0` traps.
4. **Rung D4 — `WS2_32.dll` / `WSOCK32.dll` Winsock Stubs for `SDL_net.dll`:**
   - Add `crates/winapi/src/winsock.rs` so `SDL_net.dll` binds 100% of its Winsock imports.

---

## 4. Expected End-to-End Execution Flow Once Implemented

1. `mead run "C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe"` maps `DOSBox.exe`, sees its imports from `SDL.dll` and `SDL_net.dll`, and uses Rung 10's guest `.dll` loader to map `SDL.dll` and `SDL_net.dll` from `C:\Program Files (x86)\DOSBox-0.74-3\`.
2. `SDL.dll` initializes its `windib` GDI video driver (`RegisterClassA("SDL_app")`, `CreateWindowExA`, `CreateDIBSection`) and `waveout` audio driver (`waveOutOpen`).
3. `DOSBox.exe` locates `%LOCALAPPDATA%\DOSBox\dosbox-0.74-3.conf` via `SHGetSpecialFolderPathA` + `fopen`, initializes its emulated x86 CPU core, VGA framebuffer, and internal DOS kernel, and renders the classic blue welcome box and `Z:\>` prompt via `BitBlt`.
4. Typing `MOUNT C .` and `C:` and `DIR` inside the DOSBox window enumerates the host directory via `FindFirstFileA`/`FindNextFileA` and executes 16-bit/32-bit DOS programs inside DOSBox's emulated CPU.
