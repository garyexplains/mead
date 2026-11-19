# mead — Plan

A runtime environment that runs Windows applications on any OS, without
calling the underlying Windows API. Like Wine's mission, executed as a clean
room, with one ground truth established on day one:

> **The import table is the contract.** An unmodified `.exe` was compiled
> expecting a fixed set of symbols at fixed addresses. Everything mead does
> is fulfill that contract with its own implementations. There are no
> "Windows calls" to make — only our reimplementation standing on host
> primitives (mmap, pthreads, POSIX/cocoa/win32 console, Vulkan/GL/Metal).

The scope decision that makes this tractable: **not** "compatible with
Windows" but "compatible with this class of app." The test corpus defines a
hard, enumerable finish line.

---

## Principles

1. **Corpus-driven.** Development is a ladder over five known executables
   (see below). Each app *unlocks* something; each milestone has a visible
   win. No speculative API work without an app that imports it.
2. **The loader loop.** Every import starts as a trap stub that logs
   `dll!symbol` and exits. The app tells us what to implement next, in
   dependency order. Binding gaps are failures with names attached.
3. **Pure where possible.** The `pe` parser is dependency-free and
   zero-copy. Mapping/relocation is pure Rust on `Vec<u8>`, testable on any
   OS. Host-specific code is quarantined in `mead-host` / `cfg` blocks.
4. **Measure, don't guess.** The workspace ships analysis tooling
   (`mead dump/verify/summary`, `tools/*.ps1`) and corpus tests that pin
   measured facts (import counts, entry RVAs, section layouts). Any parser
   change that breaks reality fails CI, not runtime.
5. **Crash forensics via the OS, not cleverness.** `cdb` + Windows Error
   Reporting + Event Log. Hand-rolled VEHs are forbidden (measured to
   recurse and become the crash).

---

## Architecture

```
┌───────────────────────────────────────────────────────────┐
│ mead-run CLI: run / dump / verify / summary               │
│                                                           │
│ mead-winapi: typed stubs per DLL surface, name-keyed      │
│   resolver (apiset aliases → same handlers), IAT binder   │
│                                                           │
│ mead-console: guest stdio ↔ host console (UTF-16 ↔ UTF-8) │
│ mead-rt: TEB/PEB state, arena (stable+writable guest      │
│   allocations), handles, threads/sync, exit plumbing      │
│                                                           │
│ mead-loader: map sections at a base, apply relocations,   │
│   register .pdata, (soon) TLS callbacks, delay-load       │
│                                                           │
│ mead-pe: pure PE parser — headers, sections, resources,   │
│   imports, delay imports, relocations, TLS                │
│                                                           │
│ mead-host: per-OS backends (memory, threads, time, fonts, │
│   file pickers)                                           │
└───────────────────────────────────────────────────────────┘
```

### Execution model, phased

- **Phase 1 — native x64, Windows host (current).** Map the image with
  `VirtualAlloc` (relocating if the preferred base is taken — the loader's
  rebase path pays for itself immediately), bind the IAT, call the entry
  point as a plain function. The guest runs on the *host thread's real TEB*;
  this is workable precisely because mead owns every import.
- **Phase 2 — native x64, Linux host.** `mmap PROT_EXEC` at the base,
  `arch_prctl(ARCH_SET_GS)` with a mead-built TEB/PEB (cleaner than the
  Windows-host sharing), `fork`/`exec`-based child model. Requires the
  **win64→SysV shim layer**: guest code passes args in rcx/rdx/r8/r9 (MS
  x64 ABI); our Rust stubs are SysV. Each import gets a generated trampoline
  that re-shuffles registers and stack slots.
- **Phase 3 — ARM hosts (macOS).** No native execution possible: an
  x86-64 interpreter (Box64/FEX-style) or JIT executes guest code with a
  fully emulated TEB/GS. Slowest but the "any OS" endgame; phase 1–2
  architecture carries over because everything above the CPU layer already
  treats guest code as opaque bytes.

---

## Test-app ladder (the corpus)

| # | App | Surface | What it unlocks | Status |
|---|-----|---------|-----------------|--------|
| 1 | `testapps\calc.exe` | 7 DLLs, **34 fns** | loader + CRT + `ShellExecuteW`; the "hello world" | ✅ **runs to completion** |
| 2 | `testapps\diskpart.exe` | 12 DLLs, **119 fns** | console layer (`mead-console`), heap/FILE machinery, wchar helpers, C++ runtime symbols, COM/UUID/version/registry stubs + diskless VDS COM service (`CLSID_VdsLoader` / `IVdsServiceLoader` / `IVdsService` / `IEnumVdsObject`) | ✅ **reaches `DISKPART>` loop and reports diskless runtime** |
| 3 | `testapps\softoxide-calculator.exe` | 23 DLLs, **313 fns** | windowing + message loop; native Windows D3D12/DXGI rendering and basic mouse input; Linux renderer remains open | ✅ Windows renders |
| 4 | `testapps\notepad.exe` | 50 DLLs, **315+25 fns** | GDI text (`TextOutW` et al.), common dialogs (backed by host-native pickers), registry, comctl32 ordinals, clipboard | ✅ **runs and opens files on Windows** |
| 5 | `testapps\cmd.exe` | 43 DLLs, **286+19 fns** | full console emulation + **child process spawning** (`CreateProcessW` → mead recursing into itself). When `mead cmd /c dir` works, this is a platform | ✅ **`mead run testapps\cmd.exe /c dir` and recursive child spawning work on Windows** |

Measured corpus facts (pinned in `crates/pe/tests/corpus.rs`): all x64
PE32+, none .NET, image base `0x140000000`, Windows-11-26100-era builds,
`fothk` sections in the system exes (inert for us).

The PE resource parser reads DiskPart's `RT_VERSION` tree and returns its
version blob as a borrowed file-backed slice. `mead-winapi::version` now
serves that payload through `GetFileVersionInfoSizeExW`,
`GetFileVersionInfoExW`, and the root `VerQueryValueW("\\")` query.
DiskPart's localized string table is in an external `.mui` satellite rather
than the main EXE; the Windows-host runner currently searches app-local MUI
paths and `System32\<locale>` (default locale `en-US`).

---

## Known hard problems (respect them early)

| Problem | Why it bites | Mitigation plan |
|---|---|---|
| **win64→SysV ABI shims** | Every import call from guest code re-orders registers | Generated trampolines from per-import metadata (arg count/sizes); modeled on Box64 |
| **x64 SEH / C++ exceptions** | Guests unwind through `.pdata`; MSVC EH ABI (FrameHandler3/**4**) | `.pdata` registered via `RtlAddFunctionTable` (done); EH: frame handlers return 0 ("not our frame") until the unwinding milestone; C++ throw = fatal trap for now |
| **Data exports ≠ function exports** | `_commode`-type slots receive *pointers guests write through* | Arena-backed (stable + writable); binding test guards the contract |
| **Rust `static` interiors can be read-only** | LLVM may place even AtomicU32 statics in `.rdata` | Never hand guests addresses of Rust statics; arena only |
| **Guest TLS / TEB fidelity** | `gs:[…]` accesses, `FlsAlloc`, TLS callbacks | Phase 2 builds a real mead TEB/PEB in guest memory; Linux GS base is clean; Windows-host sharing documented as caveat |
| **GPU rendering** | egui/wgpu loads render DLLs dynamically | Intercept `LoadLibraryW("dxgi"/"opengl32"/"vulkan-1")` → route to host GPU; fallback: force software path |
| **Delay-load imports** | `.didat` chains, `ResolveDelayLoadedAPI` | Pre-resolve like static imports; enumerate `pINT` (not `pIAT` — loader-mutated); both RVA-mode and legacy VA-mode (`grAttrs`) |
| **`cmd.exe`'s undocumented apiset** | `ext-ms-win-cmd-util` (13 fns) | Stub + observe; Wine precedent exists |

---

## Prior art worth reading (in order)

1. [PE format spec](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
2. Wine: `ntdll/loader.c`, the `LoadLibrary` architecture, apiset mapping
3. Box64 / FEX-Emu: ABI shim generation from metadata
4. Boxedwine: the "clean environment" premise, Wine compiled to WASM
5. The `.didat` / delay-load spec pages

## Anti-goals

- Bug-for-bug Windows compatibility beyond what the corpus exercises.
- Malware compatibility; kernel-mode guests; 16-bit.
- Reimplementing the Windows *driver* stack (diskpart politely discovers
  "there are no disks" — a perfectly correct outcome for a diskless runtime).
