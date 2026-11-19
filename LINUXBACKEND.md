# Linux Win32 GUI Backend — Rendering Design and Implementation Plan

## 1. Purpose

This document describes how Linux should display and interact with windows
created by Windows guests running under `mead`. The target is a Linux desktop
backend for the existing Win32 API implementation—not a translation of each
guest application into a separate Linux GUI toolkit.

The immediate repro is `testapps/win32-menu-sample.exe`. On Linux, its parent
window is empty while the `BUTTON` child controls appear as several separate,
decorated X11 windows. The screenshot exposes three different gaps:

1. Linux `CreateWindowExW` creates a host top-level X11 window for child
   `HWND`s instead of keeping them in their parent.
2. Linux `CreateMenu`, `AppendMenuW`, `SetMenu`, and `DrawMenuBar` currently
   return synthetic success values without storing or displaying menus.
3. Linux GDI functions such as `FillRect`, `TextOutW`, and `BitBlt` return
   success but do not draw pixels. This sample has no application `WM_PAINT`
   handler, so its status text is expected to come from `STATIC` child
   controls; with no child-control renderer, the client area stays blank.

The goal is to make this sample render a menu bar, status labels, and buttons
inside **one** decorated X11 window, accept clicks, deliver `WM_COMMAND`, and
continue updating its timer status. The same design should then support the
paint, controls, common-controls, and Notepad sample ladders.

## 2. Backend Decision: Do Not Use egui to Render Guest Windows

**The guest rendering path should not use egui.** A Win32 guest issues
`CreateWindowExW`, `SetWindowTextW`, `BeginPaint`, `TextOutW`, `BitBlt`,
`SetMenu`, and `SendMessageW` calls; it does not provide an egui widget tree.
Using egui as the guest renderer would require a second, incomplete
interpretation of Win32 controls, paint semantics, menu semantics, and window
procedures. It would also fail for applications that paint custom content
through GDI.

Instead:

- `mead-winapi` owns guest-visible `HWND`, `HMENU`, `HDC`, and GDI-object
  semantics and state.
- A mead-owned software renderer implements the first useful GDI subset into
  guest-window framebuffers.
- `mead-host` provides a narrow native-window and pixel-presentation interface.
- The Linux backend presents those pixels in X11. Later backends can present
  the same frames through Wayland, Cocoa, or another host API.
- egui remains an option for a **mead-native** configuration/debugger UI, not
  for guest Win32 windows.

This follows the project's import-table contract: the guest calls the same
Win32 imports, and only the host presentation/input layer varies by OS.

## 3. Current Linux GUI Surface

### 3.1 Implemented in `mead-host::linux_x11`

`crates/host/src/linux_x11.rs` loads `libX11.so.6` dynamically and currently
supports:

- opening one X display per mead process;
- creating, mapping, titling, and destroying a basic X11 top-level window;
- registering a guest `HWND` to an XID;
- polling X11 keyboard, mouse, and `WM_DELETE_WINDOW` events;
- translating those events into mead host events.

The X11 window is presently created with a solid background. There is no
`present_rgba`/`XPutImage` path or GDI-backed window surface yet.

### 3.2 Implemented or stubbed in `mead-winapi::user32`

The Linux runner has a mead-owned message queue and basic `WM_*` dispatch.
`CreateWindowExW` synthesizes a guest `HWND` and synchronously sends the
creation messages. However, its Linux host-window creation path currently
creates an X11 **top-level** for each non-Winit window class without checking
`WS_CHILD` or the `parent` argument. This is the direct cause of the detached
control windows in the Rung 4 screenshot.

The Linux menu functions are currently stubs:

- `CreateMenu` and `CreatePopupMenu` return fixed synthetic values;
- `AppendMenuW` returns success without recording its item;
- `SetMenu` and `DrawMenuBar` return success without drawing anything;
- `TrackPopupMenu` does not display a popup or produce a selection.

The Linux GDI functions are also mostly no-op stubs. For example, `FillRect`,
`TextOutW`, `ExtTextOutW`, `Rectangle`, and `BitBlt` return success but do not
modify a surface. Some geometry/font query APIs return plausible fixed values,
which helps guests continue initialization but does not produce pixels.

### 3.3 Existing Windows behavior

On a Windows host, `user32.rs` and its GDI entry points delegate to the real
Windows host APIs. This design document targets the **Linux** path; it must not
regress the existing Windows host-window and D3D12/DXGI paths.

## 4. Target Architecture

```text
                         Guest PE (Win64 ABI)
                                  |
       USER32: HWND tree, message queue, menus, built-in controls
                                  |
       GDI32: HDC state, GDI objects, bitmap surfaces, raster ops
                                  |
                    mead software framebuffer
                                  |
       mead-host DisplayBackend: create / present / events / destroy
                                  |
                        Linux X11 backend
```

### 4.1 Guest window tree belongs to mead

Keep a single mead-owned registry for guest windows on every OS. A window
record should contain at least:

```text
GuestWindow {
    hwnd, parent, owner, children,
    class_name, wndproc, control_id,
    style, ex_style, client_rect, window_rect,
    title_or_control_text, visible, enabled,
    menu, invalid_region,
    host_window_id: Option<HostWindowId>,
    client_surface: SurfaceId,
}
```

Rules:

- Only a top-level guest window receives a decorated host window.
- `WS_CHILD` windows remain child nodes of the parent guest `HWND`; they never
  become independent X11 top-levels.
- `HWND` remains a mead token. Never make it equal an XID or a Rust object
  address.
- Hit testing, child ordering, `GetDlgCtrlID`, `GetDlgItem`, and message routing
  use the mead window tree, not the host toolkit's widget tree.
- Destroying a parent destroys/removes its guest descendants and host backing
  state in a defined order.

### 4.2 Thin host display interface

Add a small platform-neutral interface in `crates/host`, with operations
equivalent to:

```rust
trait DisplayBackend {
    fn create_window(&self, title: &str, width: u32, height: u32) -> HostWindowId;
    fn set_title(&self, id: HostWindowId, title: &str);
    fn resize(&self, id: HostWindowId, width: u32, height: u32);
    fn present_rgba(&self, id: HostWindowId, width: u32, height: u32, pixels: &[u8]);
    fn poll_events(&self) -> Vec<HostEvent>;
    fn destroy_window(&self, id: HostWindowId);
}
```

The interface should not expose `HWND`, GDI handles, XIDs, or Xlib types.
`mead-host::linux_x11` maps `HostWindowId` to XID internally. Its initial
presenter can use `XCreateImage`/`XPutImage` (or an XShm fast path later) to
upload a CPU-rendered frame. Retain the image/storage per host window and
recreate it on resize; be explicit about who owns/frees `XImage::data`.

## 5. Software GDI and Surface Model

### 5.1 Pixel format and surfaces

Start with one documented 32-bit pixel format, preferably tightly specified
BGRA or RGBA byte order with a known alpha convention. Implement:

- one client-area surface per top-level guest window;
- memory bitmap surfaces for `CreateCompatibleBitmap` and `CreateDIBSection`;
- clipping to the destination surface and safe clipping of negative or
  out-of-bounds coordinates;
- stable guest pointers for DIB-section bits (the guest may write pixels
  directly);
- explicit stride/width/height metadata, rather than assuming `width * 4` for
  every bitmap.

`GetDC(hwnd)` and `BeginPaint(hwnd, &ps)` create or retrieve an `HDC` token
whose target is the guest window's client surface. `CreateCompatibleDC(hdc)`
creates a memory DC. `SelectObject` updates that DC's selected bitmap, font,
pen, and brush. A display DC and a memory DC must not share one global
"currently selected object" state.

### 5.2 GDI object handles

Use a typed handle table, not fixed success tokens such as `0x1006_0005` for
every bitmap. Minimum object types:

- `Brush { color }`;
- `Pen { style, width, color }`;
- `Font { LOGFONTW fields, resolved host face/metrics }`;
- `Bitmap { width, height, stride, pixel format, pixels }`;
- stock objects (white/black/null brush, stock fonts, etc.).

Keep guest handles stable and validate object type on selection/use. `DeleteObject`
must release an unselected object or return failure when it is selected into a
DC, rather than silently accepting every value.

### 5.3 First useful raster operations

Implement these on the CPU before considering GPU acceleration:

1. **Painting lifecycle:** `BeginPaint`, `EndPaint`, `InvalidateRect`,
   `ValidateRect`, `UpdateWindow`, and `WM_PAINT` invalid-region bookkeeping.
2. **Primitives:** `FillRect`, `FrameRect`, `Rectangle`, `Ellipse`,
   `MoveToEx`, `LineTo`, `PatBlt`, and at least `SRCCOPY` for `BitBlt`.
3. **Text:** `SetTextColor`, `SetBkColor`, `SetBkMode`, `TextOutW`,
   `ExtTextOutW`, `DrawTextW`, `GetTextMetricsW`, and
   `GetTextExtentPoint32W`.
4. **Memory GDI:** `CreateCompatibleDC`, `CreateCompatibleBitmap`,
   `SelectObject`, `DeleteDC`, and `BitBlt` between memory and window DCs.
5. **DIB sections:** `CreateDIBSection` for SDL/software renderers and any
   guest that draws by writing directly into bitmap memory.

For Linux text, use a host font service (FreeType/fontconfig, loaded behind
`mead-host`) or a bundled redistributable font. Keep text measurement and text
rasterization on the same metrics path. A fixed bitmap font is acceptable as
a first diagnostic fallback, but should be reported as a fallback rather than
pretending to match Windows `Segoe UI` metrics.

Convert Win32 `COLORREF` (`0x00BBGGRR`) explicitly to the framebuffer format.
Honor `TRANSPARENT`/`OPAQUE` background mode and common `DrawTextW` flags used
by the samples. Start with clipping, baseline placement, and single-line text;
add word wrapping and alignment incrementally.

## 6. Child Controls and Menus

### 6.1 Built-in controls

The Rung 4 screenshot uses `STATIC` and `BUTTON` child controls; it does not
need an X11 top-level per control. Render these controls into the parent's
client surface:

- `STATIC`: text, alignment, optional border;
- `BUTTON`/`BS_PUSHBUTTON`: raised border, pressed state, label, focus state;
- `EDIT`: text buffer, selection/caret, keyboard editing, horizontal scroll;
- `LISTBOX`: rows, selection, scrolling, and `LB_*` messages.

Control text should be stored per guest child `HWND`; implement
`SetWindowTextW`, `GetWindowTextW`, `SetDlgItemTextW`, `GetDlgItemTextW`,
`GetDlgItem`, and `GetDlgCtrlID` against the same registry. Do not use
`XStoreName` to display child-control captions: it sets a top-level X11 window
title, which is why the screenshot shows detached caption windows.

On host mouse input, mead hit-tests the client coordinates against visible,
enabled children. A button click should produce the normal sequence (including
capture/press state as needed) and send the parent:

```text
WM_COMMAND
  LOWORD(wParam) = control ID
  HIWORD(wParam) = BN_CLICKED (0)
  lParam         = child HWND
```

Keyboard focus and `WM_CHAR` generation should be added after mouse activation
works. `TranslateMessage` must turn relevant key-down events into `WM_CHAR`
using the host keymap and current modifier state.

### 6.2 Menus

Replace Linux's fixed fake menu handles with an `HMENU` tree:

```text
Menu { items: Vec<MenuItem> }
MenuItem = String { id, text, flags } | Popup { submenu, text, flags } | Separator
```

`CreateMenu`/`CreatePopupMenu` allocate distinct handles;
`AppendMenuW`/`InsertMenuW` mutate the tree; `SetMenu` associates the menu bar
with an `HWND`; `GetMenu`/`GetSubMenu` return the stored handles;
`CheckMenuItem`/`EnableMenuItem` update item state. `DrawMenuBar` marks the
window surface dirty.

Render the menu bar at the top of the client frame (or reserve a non-client
menu strip in window layout), then draw popups on activation. Hit testing must
map a selected item back to `WM_COMMAND`. Handle `MF_POPUP`, `MF_SEPARATOR`,
`MF_CHECKED`, `MF_GRAYED`/`MF_DISABLED`, and keyboard accelerators as the
ladder grows. Menu visual state belongs in mead, not in X11 window decorations.

## 7. Invalidation, Event Loop, Timers, and Presentation

### 7.1 Paint/invalidation contract

- `InvalidateRect` merges a client rectangle into the guest window's update
  region.
- `UpdateWindow` synchronously sends `WM_PAINT` when the region is nonempty.
- The queued message loop schedules `WM_PAINT` for invalid windows and drains
  raw host events without starving timers or posted messages.
- `BeginPaint` supplies the update rectangle in `PAINTSTRUCT`; `EndPaint`
  validates it and presents the changed surface.
- Host `Expose` and resize events invalidate/present the corresponding window.

Avoid presenting once per GDI pixel operation. Batch drawing within a paint
cycle or `BitBlt`, then upload one dirty rectangle/frame to X11. This reduces
`XPutImage` traffic and makes double-buffered guest code behave correctly.

### 7.2 Timers

Linux `SetTimer` currently returns an ID but does not schedule `WM_TIMER`.
Add a deadline table keyed by `(HWND, timer ID)`, based on `Instant`, and have
the message pump enqueue `WM_TIMER` when deadlines expire. `KillTimer` removes
the timer. If a callback pointer is supplied, call it with the Win32 callback
signature rather than also posting `WM_TIMER` (matching the API contract).

### 7.3 Host event flow

```text
X11 Key/Button/Motion/Configure/Expose/WM_DELETE_WINDOW
    -> HostEvent
    -> locate top-level guest HWND / hit-test child HWND
    -> update mead focus/capture/control state
    -> queue WM_KEYDOWN / WM_CHAR / WM_LBUTTONDOWN / WM_COMMAND / WM_SIZE / WM_CLOSE
    -> GetMessageW / DispatchMessageW / guest WndProc
    -> GDI surface updates
    -> present dirty pixels to X11
```

Use one X11 window per guest top-level `HWND`; children, menus, and common
controls are rendered within mead's tree. A popup-menu surface may use an
override-redirect X11 child/popup if necessary, but it must map back to a guest
`HMENU` and selection must dispatch the appropriate guest command.

## 8. Implementation Milestones

### L1 — Fix window hierarchy and screenshot regression

- Make Linux create a host window only for a top-level guest window.
- Record guest parent, child ID, style, bounds, and text for every child.
- Remove the detached X11 windows in `win32-menu-sample.exe`.
- Add an Xvfb regression test that verifies one top-level host window is
  created for the sample, not one host window per `BUTTON`/`STATIC`.

### L2 — Visible static and button controls + menu bar

- Add software-rendered `STATIC` and `BUTTON` controls to the parent surface.
- Store/display menu trees; draw `File`, `Edit`, and `Timer` menu headers.
- Route a button click to the parent `WM_COMMAND`; verify Copy/Paste/Step/Pause
  button actions in the sample log and screenshot.

### L3 — Software GDI surface and paint contract

- Add per-window/bitmap surfaces and HDC state.
- Implement `FillRect`, `TextOutW`/`DrawTextW`, `Rectangle`, `LineTo`,
  `CreateCompatibleBitmap`, and `BitBlt(SRCCOPY)`.
- Verify `win32-paint-sample.exe` output against a checked-in reference image.

### L4 — Input, edit controls, menus, and timers

- Add `EDIT` keyboard editing/caret and `WM_CHAR` translation.
- Add popup menu hit testing, checked/disabled state, and `WM_COMMAND` delivery.
- Add `WM_TIMER` scheduling and kill/rearm semantics.
- Verify the Rung 4 sample updates its tick label and clipboard status without
  producing extra decorated X11 windows.

### L5 — Broader graphics and app compatibility

- Add ellipses, arcs/polygons, clipping regions, advanced `BitBlt` ROPs,
  palettes, DIB sections, font metrics, Unicode shaping, and DPI behavior as
  required by concrete apps.
- Use the Notepad and registry samples as acceptance tests; keep common dialogs
  and native file picking as a separately scoped host-service feature.

## 9. Test Strategy and Acceptance Criteria

### Automated tests

- Unit-test COLORREF conversion, pixel clipping, rect fills, line endpoints,
  text metrics, bitmap orientation/stride, and `SRCCOPY`.
- Unit-test `HWND` parent/child lifetime, menu ownership, `HMENU` item order,
  button hit testing, and `WM_COMMAND` packing.
- Test `BeginPaint`/`EndPaint` validation and `InvalidateRect` coalescing.
- Use Xvfb in Linux CI where possible; make headless tests independent of
  `DISPLAY`.

### Sample acceptance

For `win32-menu-sample.exe`, the target screenshot has:

1. Exactly one decorated host X11 window for the main guest window.
2. A visible `File | Edit | Timer` menu strip.
3. Two readable status lines and four embedded buttons in the client area.
4. No stray decorated windows for guest child controls.
5. A timer tick counter that updates approximately every 250 ms.
6. Button and menu activation that updates text and sends the expected
   `WM_COMMAND` to the guest window procedure.
7. Close-button and Escape handling that delivers `WM_CLOSE`,
   `WM_DESTROY`/`PostQuitMessage`, and exits cleanly.

For `win32-paint-sample.exe`, the target is a nonblank guest-drawn canvas with
its expected text, lines, rectangles, and click/paint updates—not merely an
X11 window with a title.

## 10. Risks and Scope Boundaries

- This is a Win32 compatibility layer, not a general-purpose Linux widget
  toolkit. The renderer implements the Win32 calls exercised by the corpus and
  adds APIs only when a target app needs them.
- Pixel-perfect parity with Windows GDI is not the first milestone. Correct
  clipping, state, coordinates, and common color/text behavior come first.
- Host font metrics vary; use a deterministic bundled font for tests and a
  host font fallback for user-facing rendering.
- Guest calls can be concurrent. Window/GDI registries need synchronization,
  but never hold their global lock while calling a guest WndProc.
- Guest pointers in DIB sections and HDC state must remain stable for the
  duration required by Win32; do not expose pointers into movable Rust `Vec`s.
- Menus, dialogs, accessibility/UIA, IME, complex Unicode shaping, printer
  DCs, and advanced ROPs are separate compatibility milestones, not reasons to
  substitute egui for the guest's Win32 surface.
