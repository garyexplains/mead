# Mead

Mead is a Rust runtime for running Windows applications on Linux. It loads
Windows executables and DLLs in Portable Executable (PE) format and provides
Win32 APIs backed by Linux services. On x86-64 Linux, Mead can run supported
64-bit and 32-bit Windows programs, including command-line and graphical apps.
Compatibility depends on the APIs each program uses.

## Build and run on Linux

You need an x86-64 Linux system, a recent stable Rust toolchain with Cargo, and
a system linker (provided by `build-essential` on Debian and Ubuntu).
Graphical applications need a running X11 display with `DISPLAY` set and the
X11 client library (`libx11-6` on Debian and Ubuntu).

From the repository root, build Mead and launch the included Win32 menu sample.

```sh
cargo build -p mead-run
./target/debug/mead run ./testapps/win32-menu-sample.exe
```

To run your own executable, pass its Linux path. Arguments after the executable
path are passed to the Windows program.

```sh
./target/debug/mead run "/path/to/Windows App.exe" arg1
```

For an optimized build, use `cargo build --release -p mead-run` and run
`./target/release/mead` with the same arguments.

## Linux configuration

Mead creates `~/.mead/mead.conf` on first use and copies any existing
`drives.conf` entries into it. Set `MEAD_CONFIG_DIR` to use a separate
configuration directory. Relative drive roots resolve from that directory.

```ini
C = C
# D = /path/to/another/drive
use_external_runtimes = true
```

Set `use_external_runtimes = false` to disable loading native guest DLLs from
shared runtime locations on C:. These include `C:\Runtimes`, System32, SysWOW64,
WinSxS, Microsoft.NET, and the dotnet, Java, and Eclipse Adoptium folders under
either Program Files directory. Application-local DLLs outside these directories
and Mead's built-in APIs remain available. Relaunch Mead after changing the file.

## Visual C++ runtime

Mead searches the guest `C:\Windows\System32` for shared x64 DLLs when
`use_external_runtimes` is enabled. To install the Microsoft Visual C++
redistributable in the configured guest drive, run the original setup.

```sh
./target/debug/mead run ~/Downloads/VC_redist.x64.exe
```

For a silent install, append `/install /quiet /norestart`. Setup runs its
bundled x64 Minimum and Additional MSI packages and writes their DLLs to the
guest System32 directory. Mead reads the package version and file list from
the MSI metadata. Interactive and silent installation were verified with
version 14.52.37029.
