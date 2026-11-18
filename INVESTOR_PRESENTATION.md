# mead — Investor Technical Overview

**16-slide Markdown outline · Engineering snapshot: November 2026**

> **Scope note:** This deck sizes the engineering problem against mead's measured
> five-executable corpus. It is not a Windows-wide export count or a market-size
> (TAM) estimate. “Supported” always means verified for the named target and
> host, not general Windows compatibility.

---

# Slide 1 — mead: A scoped Windows application runtime

**Goal: run selected, unmodified x64 Windows applications across host operating systems.**

- mead parses and maps the Windows PE executable, supplies the imported API/runtime contracts, and connects those contracts to host services.
- The engineering thesis: compatibility can be expanded app cohort by app cohort, using each binary's imports as a measurable starting point.
- **Demo proof point:** the SoftOxide calculator renders on Windows; one host-injected native mouse click on `7` changes the guest display from `0` to `7`.

*Visual: show the live calculator and the PE → mead runtime → host services path.*

---

# Slide 2 — The product boundary: applications, not all of Windows

- The guest executable is not recompiled; mead fulfills the contracts its imports expect.
- The product is a user-mode runtime for selected desktop and console workloads—not a Windows kernel, driver stack, or virtual machine.
- Host-native primitives can back display, graphics, files, clocks, and synchronization while the guest sees a Windows-facing contract.
- Market segments and TAM need separate customer validation; the repository measures technical scope, not commercial demand.

*Talk track: “The investment decision is which app cohorts to make reliable—not whether to recreate every Windows export.”*

---

# Slide 3 — The import table is the engineering contract

- An import reference includes more than a name: DLL/API-set identity, ordinal or symbol, Win64 calling convention, data layout, return/error behavior, and sometimes callbacks or persistent state.
- Static imports are bound through the guest IAT; optional APIs are resolved by name; delay-load imports form a separate dependency path.
- Unimplemented calls are diagnostic traps. Runtime traces identify the next real dependency; handlers and corpus tests turn each discovery into a regression-tested implementation.
- This makes scope enumerable for a chosen binary set while avoiding speculative implementation of unrelated Windows APIs.

*Visual: PE import → diagnostic trap → typed handler → regression test.*

---

# Slide 4 — A measured five-application starting corpus

| Target | Static imports | Delay imports | Current evidence |
|---|---:|---:|---|
| Windows Calculator launcher | 34 | 0 | Guest starts and exits; delegates `ShellExecuteW` to the host shell |
| DiskPart | 119 | 0 | All 119 bind; version/MUI resources and formatted banner work; VDS COM is the blocker |
| SoftOxide calculator | 313 | 0 | Windows D3D12/DXGI UI renders; basic host-injected mouse click verified |
| Notepad | 315 | 25 | PE/import corpus measured; GDI, dialogs, registry, and delay-load work remain |
| `cmd.exe` | 286 | 19 | PE/import corpus measured; console fidelity and child-process model remain |

- **1,067 static + 44 delay-load references = 1,111 total import entries.**
- Across the corpus, that is **878 distinct DLL-qualified symbol/ordinal pairs** after deduplication (DLL-name case normalized). It is not 878 wholly independent implementations: aliases and repeated names can share handlers.
- Counts are import references—not the Windows export universe. The five images are x64 PE32+ and none is a .NET image.

*Evidence: `mead summary` and the pinned PE corpus tests; 135 static and 11 delay-import DLL descriptors before cross-image deduplication.*

---

# Slide 5 — Architecture: a guest contract over host backends

```text
Unmodified x64 PE application
        │
        ├── mead-pe       parse headers, sections, imports, TLS, resources
        ├── mead-loader   map image, relocate, bind IAT, register unwind data
        ├── mead-rt       guest state, memory/handles, threads, sync, exit
        ├── mead-winapi   typed Win32/CRT/NT/COM-facing handlers
        ├── mead-console  guest stdio ↔ host console
        └── mead-host     per-OS memory, files, window, graphics, time
```

- The guest API contract stays distinct from the host implementation.
- A host backend may use native facilities (for example, a Windows HWND and D3D12 device) without treating the guest's import table as a call-through to Windows.
- The same boundary is the portability seam—and the place where OS-specific differences must be tested.

---

# Slide 6 — PE loading and Windows process startup

- PE32+ describes machine type, subsystem, image base, sections, entry RVA, data directories, and imports; RVAs must be translated correctly after mapping.
- The loader maps sections, applies base relocations when needed, resolves the IAT, and handles runtime metadata such as `.pdata`, TLS, and resources.
- Startup then crosses compiler/runtime code before reaching the app's `main`/`WinMain`; console and GUI subsystem choices change the expected startup and handles.
- mead's corpus parser is pure Rust and pinned against real binaries; all five current targets are x64 PE32+ Windows-11-era images.

*Visual: file bytes → mapped image → relocations/IAT/TLS → CRT startup → application entry.*

---

# Slide 7 — ABI, TEB/PEB, and host execution modes

- Windows x64 passes the first integer/pointer arguments in `RCX`, `RDX`, `R8`, `R9`; stack slots, shadow space, preserved registers, and callback ABI are part of correctness.
- **Windows x64 is the strongest current path:** native guest instructions run in-process; the host TEB is used, with guest PE static TLS refreshed around host calls.
- **Linux x64 is partial:** a Win64→SysV shim and synthesized TEB/PEB/GS foundation exist; the calculator reaches an X11 window but its DX12-only build does not render there.
- **macOS/ARM is a separate CPU problem:** an x86-64 interpreter or JIT is required; API compatibility alone cannot execute x64 instructions on ARM.

*Speaker note: this is a runtime, not a security boundary; isolation needs a separate design.*

---

# Slide 8 — Win32 compatibility is many semantic subsystems

- **Kernel/process:** modules, heaps, TLS/FLS, environment, time, error state, and process/thread services.
- **Storage/console:** file handles, directory enumeration, Unicode conversions, console modes, stdio, and child-process inheritance.
- **USER32/synchronization:** window classes, HWND lifecycle, messages, input, callbacks, events, timers, mutexes, and waits.
- **Runtime and system edges:** `ntdll` contracts, version/resources, COM/UUID, UCRT/MSVCRT, and API-set aliases.
- A “stub that returns success” is not equivalent to correct behavior: structure layout, state, timing, callback order, and failure codes are observable contracts.

*Visual: group imports into kernel, console/storage, USER32, sync, CRT, COM, and graphics lanes.*

---

# Slide 9 — Console apps add a process and terminal model

- DiskPart and `cmd.exe` are console-subsystem programs: startup information, standard handles, wide-character I/O, code pages, input echo, screen state, and exit codes matter.
- DiskPart already reads its PE version resource, loads its MUI string satellite, and prints a correctly formatted banner; its next blocker is the VDS COM service.
- `cmd.exe` adds a deeper milestone: `CreateProcessW`, argument/environment handling, inherited stdio, filesystem behavior, and reliable child exit propagation.
- This is distinct from a GUI renderer and is a high-value test of runtime and host-process boundaries.

*Milestone demonstration: `mead cmd /c dir` only after child-process semantics are implemented and regression-tested.*

---

# Slide 10 — Win32 window lifecycle and input

- A GUI app registers a class, creates an HWND, receives synchronous creation messages, runs a message loop, and expects callbacks on the correct ABI and thread state.
- mead forwards native window messages through a host WndProc proxy that refreshes guest TLS before entering guest code.
- Native mouse down/up, capture/release, and redraw invalidation are exercised end to end: one host-injected click on the guest `7` key changed `0` to `7`.
- This is a verified interaction slice—not a claim of complete keyboard, raw-input, IME, UI Automation, or accessibility coverage.

*Visual: show the click trace alongside the calculator result.*

---

# Slide 11 — Graphics: reuse host devices, keep renderer scope explicit

- The SoftOxide test binary creates a real host window and renders egui through native Windows D3D12/DXGI; native synchronization handles are needed for GPU fence completion.
- mead supplies the guest-facing window/runtime side and bridges selected dynamic graphics imports to host facilities.
- Linux currently reaches a visible X11 window but cannot render this DX12-only binary. The next choice is a Vulkan-enabled guest build or a D3D12-on-Vulkan translation path.
- A functioning graphics backend is a platform milestone, not proof that every DirectX version, GPU feature, or application renderer is compatible.

---

# Slide 12 — Windows “framework support” means separate stacks

| App technology | What sits above/beside Win32 | mead status |
|---|---|---|
| Win32 desktop | Direct imports, messages, GDI/DirectX, common controls | Current app-facing scope; implemented corpus-first |
| Windows Forms | CLR/.NET, managed controls, Win32/GDI integration | Not implemented |
| WPF | CLR/.NET, XAML, retained-mode composition/rendering | Not implemented |
| UWP | WinRT, package identity, activation, app-container model | Not implemented |
| WinUI 3 | Windows App SDK, XAML/WinRT, composition and activation choices | Not implemented |

- Win32 is an API surface; WPF/WinUI/UWP are higher-level frameworks and app models.
- Implementing a set of USER32 imports does not provide XAML, WinRT, package activation, framework libraries, or sandbox semantics.
- Framework inclusion should be chosen by target-app demand; each adds contracts but can reuse lower-level loader and host layers.

---

# Slide 13 — C/C++ runtime now; C#/.NET is a new runtime program

**C/C++ side — partial and corpus-driven**

- CRT startup, heap/stdio/formatting, UCRT math, TLS/FLS, and compiler helper imports are distinct from Win32.
- Current targets exercise MSVCRT/UCRT/VCRuntime symbols; DiskPart reaches its banner, and the egui app needs scalar CRT math.
- Full MSVC C++ exception/unwind behavior, RTTI/STL coverage, and runtime-version breadth remain substantial gaps.

**C#/.NET side — not present in the current corpus**

- A managed target requires CLR/CoreCLR or another compatible runtime, metadata loading, JIT/AOT strategy, garbage collection, base libraries, P/Invoke, and often COM/UI framework support.
- .NET Framework, modern .NET, and packaged UWP-style applications are not one interchangeable runtime target.
- None of the five measured executables is a .NET image; CLR hosting is future scope, not implied by Win32 progress.

---

# Slide 14 — How to size the work without misleading API arithmetic

- The corpus gives a baseline: **1,111 references / 878 distinct DLL-qualified pairs**. It does not determine person-months by itself.
- A constant-return API may be small; a stateful callback API, COM service, console model, or graphics contract can dominate effort despite few imports.
- Planning equation: **execution foundation + new API semantics per app cohort + host backends + runtime/framework stacks + compatibility and regression matrix**.
- The practical lever is cohort selection: reuse shared imports and infrastructure, then measure each new app's marginal dependency set and hard behaviors.
- No delivery schedule or staffing estimate is asserted here; both require a chosen app set, host OS matrix, fidelity bar, and security boundary.

*Visual: fixed foundation + app-specific delta + platform/framework multipliers.*

---

# Slide 15 — Milestones with testable investment gates

1. **Close the current vertical slice:** keep the Windows calculator interactive; pin mouse/render regressions; resolve DiskPart's VDS/diskless behavior.
2. **Complete a conventional GUI cohort:** Notepad needs delay-load binding, GDI text, registry semantics, clipboard, and host-native common dialogs.
3. **Complete a console/process cohort:** implement console fidelity and child-process creation; acceptance target is a useful `cmd /c` workflow.
4. **Expand host coverage:** decide and validate a Linux graphics path; then scope macOS x64 and ARM execution separately.
5. **Add managed frameworks only on evidence:** size CLR/.NET, WinUI, WPF, or UWP against named customer applications.

- Gate every step on an unmodified target, observable end-to-end behavior, import coverage, and repeatable tests—not on stub count alone.

---

# Slide 16 — Risks, scope choices, and the investor decision

- **Hard technical tails:** Win64↔SysV ABI, guest TLS/TEB/PEB, SEH/C++ exceptions, undocumented/API-set behavior, COM, graphics, and OS-specific input/accessibility.
- **Product risk:** a corpus proves specific workloads, not broad compatibility; choose the first customer cohort and publish a compatibility matrix.
- **Security risk:** native guest instructions currently run in the runtime process; mead should not be marketed as a sandbox without a separate isolation architecture and validation.
- **Scope choices that drive the plan:** Windows-only first or multi-host; console vs GUI priority; which app cohort; whether managed UI stacks are in/out; required security and fidelity levels.

**Close:** Fund a measurable compatibility ladder—not an undifferentiated promise to “run Windows everywhere.” Validate market demand separately from the engineering evidence in this deck.
