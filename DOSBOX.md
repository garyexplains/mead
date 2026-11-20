# Running DOSBox Staging 0.83.1 under Mead

## Target build

The target is `testapps/dosbox/dosbox.exe`, from the Windows x64 distribution of **DOSBox Staging 0.83.1**. The bundled README names the release, and the executable contains the build string `0.83.1 (8888e)`. It is a native PE32+ console executable with an image base of `0x140000000`, an entry RVA of `0x5D313C`, and one static TLS callback. The package includes the normal and debugger executables, their companion DLLs, and the `resources/` and `plugins/` directories. Keep the package together when testing. [Package README](testapps/dosbox/README.txt)

The original DOSBox 0.74-3 analysis covered a separate 32-bit Windows release using SDL 1.2. The Staging build already matches Mead's x86-64 execution architecture and uses SDL2.

## Measured import surface

The import counts below are for the files in this package. A bound import can still lead to a partial implementation or stub.

| Image | Static imports | Relevant dependencies |
| --- | ---: | --- |
| `dosbox.exe` | 696 across 32 DLLs | 141 from `SDL2.dll`, 118 from `KERNEL32.dll`, 105 from `MSVCP140.dll`, 39 from `WS2_32.dll`, and 11 from `WINMM.dll`. The image also imports UCRT API sets, VCRUNTIME140, SDL2_image, and bundled codec and synthesizer DLLs. |
| `SDL2.dll` | 388 across 19 DLLs | 116 from `USER32.dll`, 80 from `KERNEL32.dll`, 25 from `GDI32.dll`, 20 from `WINMM.dll`, and 10 from `IMM32.dll`. |
| `SDL2_image.dll` | 123 across 5 DLLs | 65 from SDL2 and 29 from libpng. DOSBox imports `IMG_Load_RW` from this DLL. |
| `msvcp140.dll` | 198 across 14 DLLs | 83 from KERNEL32, plus VCRUNTIME140 and UCRT API sets. |
| `libfluidsynth-3.dll` | 176 across 18 DLLs | DirectSound, WinMM, Winsock, COM, and the MSVC runtime. |

The main executable imports SDL's window, texture, rendering, input, and audio APIs. Its direct WinMM imports cover multimedia timers and MIDI. The bundled SDL2 DLL also imports wave input and output APIs. The main executable's Winsock table includes both named imports and ordinals. [DOSBox executable](testapps/dosbox/dosbox.exe) · [SDL2 DLL](testapps/dosbox/SDL2.dll)

## Linux bring-up

On Linux x86-64 with Mead at `67a0e79`, normal launch and `--version` both exited with status **139**. Mead located and mapped the bundled `SDL2.dll`, reported **228 bound static imports and 160 misses** for that DLL, then faulted at its entry point, **`SDL2.dll+0x111E8C`**, during `DLL_PROCESS_ATTACH`. DOSBox's executable entry point was never reached, and no window appeared.

At that baseline, the Linux guest DLL loader used ordinary heap memory for DLL images and called their entry points on the host thread during import binding. The loader now retains an executable mapping for each DLL and binds the dependency graph on the active guest thread. It assigns module TLS slots, runs TLS callbacks before each DLL entry point, and installs named diagnostic traps for unresolved DLL imports. [Guest DLL loader](crates/winapi/src/kernel32/linux_dll.rs) · [Linux runner](crates/mead-run/src/run_linux.rs)

The executable now binds **573 of its 696 imports** and installs 123 diagnostic traps. The first version of the Linux DLL loader faulted during `vcruntime140.dll` process attachment when it passed a rebased UTF-16 pointer to `LoadLibraryExW`. Mead was decoding relocation type 10 as `HIGHLOW` and patching only the low 32 bits. The corrected PE decoder uses type 10 for `DIR64` and type 3 for `HIGHLOW`. [PE relocation decoder](crates/pe/src/reloc.rs)

With that correction, both `vcruntime140.dll` and `SDL2.dll` return success from `DLL_PROCESS_ATTACH`. The next fault was at `msvcp140.dll+0x300F`, where the C++ runtime copied the character classification table returned by the unresolved UCRT `__pctype_func`. After supplying that table, the initializer reached `___lc_locale_name_func` and likewise needed a readable array. Mead now supplies stable C-locale classification and name tables, the default code-page query, and the locale lock calls for immutable data. [UCRT locale exports](crates/winapi/src/ucrt.rs)

All mapped companion DLLs now complete attachment. DOSBox reaches its executable entry point and runs 114 CRT initializers. Mead now supplies `SHELL32!CommandLineToArgvW` and preserves Windows argument quoting in `GetCommandLineW`. A small native x64 guest verified argument delivery, including an empty argument, embedded quotes, trailing backslashes, and Unicode text. [Shell32 implementation](crates/winapi/src/shell32.rs)

The `--version` run now prints `dosbox-staging, version 0.83.1 (8888e)` and exits with status 0. The fixes cover CRT string lengths and comparisons, ASCII case conversion, the Win64 ABI and thread-local storage for `_errno`, and reading narrow `%s` arguments as bytes in `vfprintf`. The UCRT `abort` binding terminates the process with status 3.

Normal startup now logs `SDL: windows video initialised`. Mead reports the primary X11 screen's dimensions through `EnumDisplaySettingsW`, returns a matching monitor name through `GetMonitorInfoW`, and supports SDL's registered-class lookup through `GetClassInfoExW`. The UCRT narrow buffer formatter also makes DOSBox's startup diagnostics readable. [Win32 display and class APIs](crates/winapi/src/user32.rs) · [UCRT formatter](crates/winapi/src/ucrt.rs)

After SDL2 video initializes, DOSBox now starts its Voodoo workers and continues through mixer and OPL setup. Mead implements SRW reader/writer locks and condition-variable waits and wakes, including releasing the lock while waiting and reacquiring it before returning. [SRW implementation](crates/winapi/src/sync/srw.rs)

Linux now supplies `_time64`, `_ftime64`, `_localtime64`, and `_localtime64_s` using the host clock and time zone. A normal X11 launch ran for the full 10-second smoke test after passing the former null dereference at RVA `0x2469E9`. That run reached SDL’s `GDI32!CreateDIBSection` call. [CRT time bindings](crates/winapi/src/ucrt/linux_time.rs)

Mead now provides writable 32-bit DIB storage for SDL, along with memory device contexts, bitmap selection, and `BitBlt` copies into the X11-backed window surface. The bitmap regression test verifies row order, clipping, and object lifetime. A normal DOSBox run stayed active without creating a visible X11 window in the smoke test. That run reported unresolved CRT `strtol` calls and repeated numeric configuration errors. [Linux GDI implementation](crates/winapi/src/user32/linux_gdi.rs)

Mead now implements `strtol` with Windows’ 32-bit `long` range, end-pointer reporting, and guest `errno`. The X11 rerun cleared the numeric configuration errors and reached S3 video initialization. It then exited with status 3 when a guest C++ exception reached Mead’s fatal `_CxxThrowException` stub. The throw is `std::invalid_argument` from parsing the default `voodoo_threads=auto` as an integer. Linux now reads Win64 EH3 unwind metadata, invokes the guest catch funclet, and resumes the guest. DOSBox catches the exception and completes Voodoo initialization with its default `auto` setting. [CRT implementation](crates/winapi/src/msvcrt.rs)

To reproduce from the repository root:

```bash
cargo build -p mead-run --offline --locked
./target/debug/mead dump ./testapps/dosbox/dosbox.exe
./target/debug/mead dump ./testapps/dosbox/SDL2.dll
./target/debug/mead run ./testapps/dosbox/dosbox.exe --version
```

Run DOSBox with its default renderer on Linux with X11 and a GLX-capable `libGL.so.1`:

```bash
MEAD_QUIET=1 ./target/debug/mead run ./testapps/dosbox/dosbox.exe
```

Before the GLX bridge was added, the default renderer stopped at an `OPENGL32.DLL` load failure. In an earlier run with SDL texture output, DOSBox selected SDL’s software renderer, opened an X11 window, and stayed running for the five-second smoke test. The captured client area remained a solid color, so that run did not show a DOS prompt. SDL’s framebuffer setup now has a real compatible bitmap and a `GetDIBits` handler for 32-bit bitmap queries and scan-line reads. The X11 rerun cleared the `GetDIBits` trap, but the client area still showed a solid color. That run repeatedly reached unresolved CRT `strcpy` and `strcat` calls. [Linux GDI implementation](crates/winapi/src/user32/linux_gdi.rs)

The CRT now supplies `strcpy` and `strcat`. With both overrides, DOSBox passed the repeated string traps, reached shell history handling and loaded the default key bindings, and then exited with status 139. Two guest return addresses in the crash trace (RVAs `0x5C4F` and `0x7C615`) follow calls to `__stdio_common_vsprintf`. The formatter skipped the unsupported `%g` conversions in a VGA display log message, shifting its Win64 variadic arguments and interpreting a floating-point value as a pointer. [CRT implementation](crates/winapi/src/msvcrt.rs)

Mead now parses each printf conversion before consuming its Win64 argument and supports floating-point formats including `%g`. The X11 rerun logged VGA text mode at 70.087 Hz and stayed running for five seconds. The window contained some nonblack pixels, but the capture did not show a usable DOS prompt. SDL reached `USER32!GetUpdateRect`, which now reports pending client damage without clearing it. The follow-up X11 run stayed active with no `GetUpdateRect` trap. Its captured client area was black.

Prefix the launch command with `MEAD_QUIET=1` to skip Mead’s guest API trace writes while keeping DOSBox’s own output. Compare cursor timing with output redirected in both runs to isolate the cost of generating and writing the trace from the terminal’s display cost.

The Linux X11 smoke test with default Voodoo settings reaches a readable `Z:\>` prompt. Keyboard input ran `MOUNT C .`, switched to `C:`, listed a host fixture with `DIR`, printed its contents with `TYPE MEADTEST.TXT`, and returned status 0 after `EXIT`. Mead provides Linux-backed CRT streams, translates Windows paths for file discovery, preserves DOS bytes through narrow printf, and includes scan codes in X11 keyboard messages. WinMM reports that no audio device is available, which lets DOSBox use its silent mixer without repeatedly submitting audio to a missing device.

The default renderer now loads Mead’s `OPENGL32.DLL` bridge, creates a native GLX context through WGL, and presents through `SwapBuffers`. Guest OpenGL calls use typed Win64-to-System V wrappers. The X11 smoke test with both DOSBox overrides omitted reported Mesa OpenGL 4.5 and GLSL 4.50, selected the bundled CRT shader, rendered the prompt and mounted-directory listing, and exited with status 0. The tested X11 session did not offer a compatible swap-control extension, so DOSBox reported that changing vsync was unsupported. The SDL texture setting remains available for the software rendering path. [OpenGL bridge](crates/winapi/src/opengl.rs)

Package fingerprint for `dosbox.exe` (SHA-256):

```text
c519d2bea066a11fae2c3c5baab4ec7c08db5b92200aa7dd7bc348682262e59e
```

## Implementation milestones

1. **Linux guest DLL mapping and attachment.** Executable mappings, dependency-first initialization, module TLS on the attaching thread, and diagnostic traps are in place. Keep checking the DLL sample for named and ordinal exports, and use DLLs with TLS callbacks to exercise initialization order. [DLL sample](testapps/win32-dll-sample)
2. **Get DOSBox through startup.** The `--version`, SDL2 video, Voodoo worker, and CRT time milestones pass. [Import binder](crates/winapi/src/lib.rs)
3. **Reach a usable DOS prompt.** The software renderer, keyboard input, mounted-directory listing, file reads, and guest exit pass the X11 smoke test. A forced X11 resize kept keyboard input working but clipped the DOS image. [Linux backend plan](LINUXBACKEND.md) · [GDI exports](crates/winapi/src/user32.rs)
4. **Verify optional hardware and rendering paths separately.** The default OpenGL renderer passes the X11 smoke test through GLX. Audio playback, MIDI, and networking still need coverage. These features have separate runtime paths, though their DLL imports may still need to resolve during startup. [Import binder](crates/winapi/src/lib.rs)
