//! Linux host display backend: X11 windows for guest HWND tokens.
//!
//! Mead loads `libX11.so.6` with `dlopen` at runtime (WSLg and every desktop
//! Linux provide it) and opens one display for the process. Guest top-level
//! windows get real X11 windows so a GPU backend (Vulkan/Mesa) can present
//! to them.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// A `dlopen`ed library handle.
pub struct HostLibrary {
    handle: usize,
}

unsafe extern "C" {
    fn dlopen(path: *const u8, mode: i32) -> usize;
    fn dlsym(handle: usize, name: *const u8) -> usize;
}

/// `RTLD_NOW | RTLD_GLOBAL`
const RTLD_NOW_GLOBAL: i32 = 0x2 | 0x100;

impl HostLibrary {
    /// Load a shared object, or `None` when the host lacks it.
    pub fn load(path: &str) -> Option<Self> {
        let mut path_bytes = path.as_bytes().to_vec();
        path_bytes.push(0);
        let handle = unsafe { dlopen(path_bytes.as_ptr(), RTLD_NOW_GLOBAL) };
        if handle == 0 {
            None
        } else {
            Some(Self { handle })
        }
    }

    /// Look up a symbol; `None` when absent.
    pub fn symbol(&self, name: &str) -> Option<usize> {
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        let address = unsafe { dlsym(self.handle, name_bytes.as_ptr()) };
        if address == 0 {
            None
        } else {
            Some(address)
        }
    }
}

/// The typed Xlib entry points mead needs.
#[allow(non_snake_case)]
struct Xlib {
    XInitThreads: unsafe extern "C" fn() -> i32,
    XVisualIDFromVisual: unsafe extern "C" fn(usize) -> usize,
    XFree: unsafe extern "C" fn(*mut std::ffi::c_void) -> i32,
    XDefaultVisual: unsafe extern "C" fn(usize, i32) -> usize,
    XDefaultDepth: unsafe extern "C" fn(usize, i32) -> i32,
    XDefaultGC: unsafe extern "C" fn(usize, i32) -> usize,
    XCreateGC: unsafe extern "C" fn(usize, usize, usize, *mut std::ffi::c_void) -> usize,
    XFreeGC: unsafe extern "C" fn(usize, usize) -> i32,
    XSetFunction: unsafe extern "C" fn(usize, usize, i32) -> i32,
    XCreateImage: unsafe extern "C" fn(usize, usize, u32, i32, i32, *mut u8, u32, u32, i32, i32) -> *mut XImage,
    XDestroyImage: unsafe extern "C" fn(*mut XImage) -> i32,
    XGetImage: unsafe extern "C" fn(usize, usize, i32, i32, u32, u32, usize, i32) -> *mut XImage,
    XGetPixel: unsafe extern "C" fn(*mut XImage, i32, i32) -> usize,
    XPutPixel: unsafe extern "C" fn(*mut XImage, i32, i32, usize) -> i32,
    XCreatePixmap: unsafe extern "C" fn(usize, usize, u32, u32, u32) -> usize,
    XFreePixmap: unsafe extern "C" fn(usize, usize) -> i32,
    XCreateBitmapFromData: unsafe extern "C" fn(usize, usize, *const u8, u32, u32) -> usize,
    XCreatePixmapCursor: unsafe extern "C" fn(usize, usize, usize, *const XColor, *const XColor, u32, u32) -> usize,
    XDefineCursor: unsafe extern "C" fn(usize, usize, usize) -> i32,
    XCreateFontCursor: unsafe extern "C" fn(usize, u32) -> usize,
    XFreeCursor: unsafe extern "C" fn(usize, usize) -> i32,
    XFillRectangle: unsafe extern "C" fn(usize, usize, usize, i32, i32, u32, u32) -> i32,
    XCopyArea: unsafe extern "C" fn(usize, usize, usize, usize, i32, i32, u32, u32, i32, i32) -> i32,
    XPutImage: unsafe extern "C" fn(usize, usize, usize, *mut XImage, i32, i32, i32, i32, u32, u32) -> i32,
    XOpenDisplay: unsafe extern "C" fn(name: *const u8) -> usize,
    #[allow(dead_code)] // kept for the shutdown path
    XCloseDisplay: unsafe extern "C" fn(display: usize) -> i32,
    XConnectionNumber: unsafe extern "C" fn(display: usize) -> i32,
    XDefaultScreen: unsafe extern "C" fn(display: usize) -> i32,
    XDisplayWidth: unsafe extern "C" fn(usize, i32) -> i32,
    XDisplayHeight: unsafe extern "C" fn(usize, i32) -> i32,
    XRootWindow: unsafe extern "C" fn(display: usize, screen: i32) -> usize,
    XGetInputFocus: unsafe extern "C" fn(usize, *mut usize, *mut i32) -> i32,
    XWarpPointer: unsafe extern "C" fn(usize, usize, usize, i32, i32, u32, u32, i32, i32) -> i32,
    XQueryPointer: unsafe extern "C" fn(
        usize, usize, *mut usize, *mut usize, *mut i32, *mut i32, *mut i32, *mut i32, *mut u32,
    ) -> i32,
    XGetWindowProperty: unsafe extern "C" fn(
        usize, usize, usize, i64, i64, i32, usize, *mut usize, *mut i32,
        *mut usize, *mut usize, *mut *mut u8,
    ) -> i32,
    XGetSelectionOwner: unsafe extern "C" fn(usize, usize) -> usize,
    XGetGeometry: unsafe extern "C" fn(usize, usize, *mut usize, *mut i32, *mut i32, *mut u32, *mut u32, *mut u32, *mut u32) -> i32,
    XTranslateCoordinates: unsafe extern "C" fn(usize, usize, usize, i32, i32, *mut i32, *mut i32, *mut usize) -> i32,
    XChangeProperty: unsafe extern "C" fn(usize, usize, usize, usize, i32, i32, *const u8, i32) -> i32,
    XDeleteProperty: unsafe extern "C" fn(usize, usize, usize) -> i32,
    XSendEvent: unsafe extern "C" fn(usize, usize, i32, i64, *mut u8) -> i32,
    XCreateSimpleWindow: unsafe extern "C" fn(
        display: usize,
        parent: usize,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        border_width: u32,
        border: usize,
        background: usize,
    ) -> usize,
    XStoreName: unsafe extern "C" fn(display: usize, window: usize, name: *const u8) -> i32,
    XMoveResizeWindow: unsafe extern "C" fn(usize, usize, i32, i32, u32, u32) -> i32,
    XChangeWindowAttributes: unsafe extern "C" fn(usize, usize, usize, *mut PopupAttributes) -> i32,
    XGrabPointer: unsafe extern "C" fn(usize, usize, i32, u32, i32, i32, usize, usize, usize) -> i32,
    XGrabKeyboard: unsafe extern "C" fn(usize, usize, i32, i32, i32, usize) -> i32,
    XUngrabPointer: unsafe extern "C" fn(usize, usize) -> i32,
    XUngrabKeyboard: unsafe extern "C" fn(usize, usize) -> i32,
    XMapWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
    XRaiseWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
    XUnmapWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
    XIconifyWindow: unsafe extern "C" fn(usize, usize, i32) -> i32,
    XBell: unsafe extern "C" fn(display: usize, percent: i32) -> i32,
    XFlush: unsafe extern "C" fn(display: usize) -> i32,
    XSync: unsafe extern "C" fn(display: usize, discard: i32) -> i32,
    XDestroyWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
    XSelectInput: unsafe extern "C" fn(display: usize, window: usize, mask: i64) -> i32,
    XEventsQueued: unsafe extern "C" fn(usize, i32) -> i32,
    XSetAfterFunction: unsafe extern "C" fn(
        usize, unsafe extern "C" fn(usize) -> i32,
    ) -> Option<unsafe extern "C" fn(usize) -> i32>,
    XPending: unsafe extern "C" fn(display: usize) -> i32,
    XNextEvent: unsafe extern "C" fn(display: usize, event: *mut u8),
    XInternAtom:
        unsafe extern "C" fn(display: usize, name: *const u8, only_if_exists: i32) -> usize,
    XSetWMProtocols:
        unsafe extern "C" fn(display: usize, window: usize, atoms: *const usize, count: i32) -> i32,
    XkbSetDetectableAutoRepeat: Option<unsafe extern "C" fn(usize, i32, *mut i32) -> i32>,
    XkbLookupKeySym: unsafe extern "C" fn(usize, u8, u32, *mut u32, *mut u64) -> i32,
    XLookupKeysym: unsafe extern "C" fn(key_event: *const u8, index: i32) -> u64,
}

fn transmute_symbol<T>(library: &HostLibrary, name: &str) -> Option<T> {
    let address = library.symbol(name)?;
    // SAFETY: the symbol resolves to a function with the declared signature;
    // transmute_copy avoids size-mismatch checking on the generic.
    let typed: T = unsafe { std::mem::transmute_copy(&address) };
    Some(typed)
}

/// Resolve every entry point once; `None` when the host lacks libX11.
fn resolve() -> Option<Xlib> {
    let library = HostLibrary::load("libX11.so.6")?;
    Some(Xlib {
        XInitThreads: transmute_symbol(&library, "XInitThreads")?,
        XVisualIDFromVisual: transmute_symbol(&library, "XVisualIDFromVisual")?,
        XFree: transmute_symbol(&library, "XFree")?,
        XDefaultVisual: transmute_symbol(&library, "XDefaultVisual")?,
        XDefaultDepth: transmute_symbol(&library, "XDefaultDepth")?,
        XDefaultGC: transmute_symbol(&library, "XDefaultGC")?,
        XCreateGC: transmute_symbol(&library, "XCreateGC")?,
        XFreeGC: transmute_symbol(&library, "XFreeGC")?,
        XSetFunction: transmute_symbol(&library, "XSetFunction")?,
        XCreateImage: transmute_symbol(&library, "XCreateImage")?,
        XDestroyImage: transmute_symbol(&library, "XDestroyImage")?,
        XGetImage: transmute_symbol(&library, "XGetImage")?,
        XGetPixel: transmute_symbol(&library, "XGetPixel")?,
        XPutPixel: transmute_symbol(&library, "XPutPixel")?,
        XCreatePixmap: transmute_symbol(&library, "XCreatePixmap")?,
        XFreePixmap: transmute_symbol(&library, "XFreePixmap")?,
        XCreateBitmapFromData: transmute_symbol(&library, "XCreateBitmapFromData")?,
        XCreatePixmapCursor: transmute_symbol(&library, "XCreatePixmapCursor")?,
        XDefineCursor: transmute_symbol(&library, "XDefineCursor")?,
        XCreateFontCursor: transmute_symbol(&library, "XCreateFontCursor")?,
        XFreeCursor: transmute_symbol(&library, "XFreeCursor")?,
        XFillRectangle: transmute_symbol(&library, "XFillRectangle")?,
        XCopyArea: transmute_symbol(&library, "XCopyArea")?,
        XPutImage: transmute_symbol(&library, "XPutImage")?,
        XOpenDisplay: transmute_symbol(&library, "XOpenDisplay")?,
        XCloseDisplay: transmute_symbol(&library, "XCloseDisplay")?,
        XConnectionNumber: transmute_symbol(&library, "XConnectionNumber")?,
        XDefaultScreen: transmute_symbol(&library, "XDefaultScreen")?,
        XDisplayWidth: transmute_symbol(&library, "XDisplayWidth")?,
        XDisplayHeight: transmute_symbol(&library, "XDisplayHeight")?,
        XRootWindow: transmute_symbol(&library, "XRootWindow")?,
        XGetInputFocus: transmute_symbol(&library, "XGetInputFocus")?,
        XWarpPointer: transmute_symbol(&library, "XWarpPointer")?,
        XQueryPointer: transmute_symbol(&library, "XQueryPointer")?,
        XGetWindowProperty: transmute_symbol(&library, "XGetWindowProperty")?,
        XGetSelectionOwner: transmute_symbol(&library, "XGetSelectionOwner")?,
        XGetGeometry: transmute_symbol(&library, "XGetGeometry")?,
        XTranslateCoordinates: transmute_symbol(&library, "XTranslateCoordinates")?,
        XChangeProperty: transmute_symbol(&library, "XChangeProperty")?,
        XDeleteProperty: transmute_symbol(&library, "XDeleteProperty")?,
        XSendEvent: transmute_symbol(&library, "XSendEvent")?,
        XCreateSimpleWindow: transmute_symbol(&library, "XCreateSimpleWindow")?,
        XStoreName: transmute_symbol(&library, "XStoreName")?,
        XMoveResizeWindow: transmute_symbol(&library, "XMoveResizeWindow")?,
        XChangeWindowAttributes: transmute_symbol(&library, "XChangeWindowAttributes")?,
        XGrabPointer: transmute_symbol(&library, "XGrabPointer")?,
        XGrabKeyboard: transmute_symbol(&library, "XGrabKeyboard")?,
        XUngrabPointer: transmute_symbol(&library, "XUngrabPointer")?,
        XUngrabKeyboard: transmute_symbol(&library, "XUngrabKeyboard")?,
        XMapWindow: transmute_symbol(&library, "XMapWindow")?,
        XRaiseWindow: transmute_symbol(&library, "XRaiseWindow")?,
        XUnmapWindow: transmute_symbol(&library, "XUnmapWindow")?,
        XIconifyWindow: transmute_symbol(&library, "XIconifyWindow")?,
        XBell: transmute_symbol(&library, "XBell")?,
        XFlush: transmute_symbol(&library, "XFlush")?,
        XSync: transmute_symbol(&library, "XSync")?,
        XDestroyWindow: transmute_symbol(&library, "XDestroyWindow")?,
        XSelectInput: transmute_symbol(&library, "XSelectInput")?,
        XEventsQueued: transmute_symbol(&library, "XEventsQueued")?,
        XSetAfterFunction: transmute_symbol(&library, "XSetAfterFunction")?,
        XPending: transmute_symbol(&library, "XPending")?,
        XNextEvent: transmute_symbol(&library, "XNextEvent")?,
        XInternAtom: transmute_symbol(&library, "XInternAtom")?,
        XSetWMProtocols: transmute_symbol(&library, "XSetWMProtocols")?,
        XkbSetDetectableAutoRepeat: transmute_symbol(&library, "XkbSetDetectableAutoRepeat"),
        XkbLookupKeySym: transmute_symbol(&library, "XkbLookupKeySym")?,
        XLookupKeysym: transmute_symbol(&library, "XLookupKeysym")?,
    })
}

/// Process-wide state: entry points plus the open display.
struct X11State {
    lib: Xlib,
    display: usize,
    root: usize,
    screen: i32,
    /// Atoms used by the X11 `WM_PROTOCOLS` / `WM_DELETE_WINDOW` handshake.
    wm_protocols: usize,
    wm_delete_window: usize,
    wm_state: usize,
    net_wm_state: usize,
    demands_attention: usize,
    foreground_grant: usize,
    maximize_atoms: [usize; 2],
}

static STATE: OnceLock<Option<X11State>> = OnceLock::new();

fn state() -> Option<&'static X11State> {
    STATE
        .get_or_init(|| {
            let lib = resolve()?;
            if unsafe { (lib.XInitThreads)() } == 0 {
                return None;
            }
            let display = unsafe { (lib.XOpenDisplay)(std::ptr::null()) };
            if display == 0 {
                return None;
            }
            if let Some(set_repeat) = lib.XkbSetDetectableAutoRepeat {
                let mut supported = 0;
                unsafe { set_repeat(display, 1, &mut supported) };
            }
            let screen = unsafe { (lib.XDefaultScreen)(display) };
            let root = unsafe { (lib.XRootWindow)(display, screen) };
            let protocols = b"WM_PROTOCOLS\0";
            let wm_protocols = unsafe { (lib.XInternAtom)(display, protocols.as_ptr(), 0) };
            let delete_window = b"WM_DELETE_WINDOW\0";
            let wm_delete_window = unsafe { (lib.XInternAtom)(display, delete_window.as_ptr(), 0) };
            let wm_state = unsafe { (lib.XInternAtom)(display, c"WM_STATE".as_ptr().cast(), 0) };
            let atom = |name: &std::ffi::CStr| unsafe { (lib.XInternAtom)(display, name.as_ptr().cast(), 0) };
            let net_wm_state = atom(c"_NET_WM_STATE");
            let demands_attention = atom(c"_NET_WM_STATE_DEMANDS_ATTENTION");
            let maximize_atoms = [
                atom(c"_NET_WM_STATE_MAXIMIZED_VERT"),
                atom(c"_NET_WM_STATE_MAXIMIZED_HORZ"),
            ];
            let foreground_grant = atom(c"_MEAD_FOREGROUND_GRANT");
            Some(X11State {
                lib,
                display,
                root,
                screen,
                wm_protocols,
                wm_delete_window,
                wm_state,
                net_wm_state,
                demands_attention,
                foreground_grant,
                maximize_atoms,
            })
        })
        .as_ref()
}

/// Size of the X11 screen used by guest top-level windows.
pub fn display_size() -> Option<(i32, i32)> {
    let state = state()?;
    let width = unsafe { (state.lib.XDisplayWidth)(state.display, state.screen) };
    let height = unsafe { (state.lib.XDisplayHeight)(state.display, state.screen) };
    (width > 0 && height > 0).then_some((width, height))
}

#[path = "linux_x11/randr.rs"]
mod randr;

pub fn display_timing() -> Option<[u32; 2]> {
    let state = state()?;
    randr::timing(state.display, state.root)
}

/// A real host window created for a guest HWND token.
#[derive(Debug, Clone, Copy)]
pub struct HostWindow {
    /// The X11 window id; pass this to Vulkan's xlib surface.
    pub xid: usize,
}

/// Create a visible host window: title, size, position.
///
/// `None` when the host has no X11 display (headless or Wayland-only).
pub fn create_window(title: &str, width: u32, height: u32, visible: bool) -> Option<HostWindow> {
    let state = state()?;
    let mut title_bytes = title.as_bytes().to_vec();
    title_bytes.push(0);
    let xid = unsafe {
        (state.lib.XCreateSimpleWindow)(
            state.display,
            state.root,
            0,
            0,
            width.max(1),
            height.max(1),
            0,
            0,             // border
            0x00_20_30_40, // background color
        )
    };
    if xid == 0 {
        return None;
    }
    unsafe { (state.lib.XStoreName)(state.display, xid, title_bytes.as_ptr()) };

    // Keyboard, mouse, and close-button events are routed into the guest's
    // message queue by `poll_events`.
    const KEY_PRESS_MASK: i64 = 0x0000_0001;
    const KEY_RELEASE_MASK: i64 = 0x0000_0002;
    const BUTTON_PRESS_MASK: i64 = 0x0000_0004;
    const BUTTON_RELEASE_MASK: i64 = 0x0000_0008;
    const POINTER_MOTION_MASK: i64 = 0x0000_0040;
    const EXPOSURE_MASK: i64 = 0x0000_8000;
    const VISIBILITY_CHANGE_MASK: i64 = 0x0001_0000;
    const STRUCTURE_NOTIFY_MASK: i64 = 0x0002_0000;
    const FOCUS_CHANGE_MASK: i64 = 0x0020_0000;
    const PROPERTY_CHANGE_MASK: i64 = 0x0040_0000;
    unsafe {
        (state.lib.XSelectInput)(
            state.display,
            xid,
            KEY_PRESS_MASK
                | KEY_RELEASE_MASK
                | BUTTON_PRESS_MASK
                | BUTTON_RELEASE_MASK
                | POINTER_MOTION_MASK
                | EXPOSURE_MASK
                | VISIBILITY_CHANGE_MASK
                | STRUCTURE_NOTIFY_MASK
                | FOCUS_CHANGE_MASK
                | PROPERTY_CHANGE_MASK,
        );
    }
    if state.wm_delete_window != 0 {
        unsafe {
            (state.lib.XSetWMProtocols)(state.display, xid, &state.wm_delete_window, 1);
        }
    }
    if visible {
        unsafe { (state.lib.XMapWindow)(state.display, xid) };
    }
    flush(state);
    Some(HostWindow { xid })
}

#[repr(C)]
#[derive(Default)]
struct PopupAttributes {
    background_pixmap: usize,
    background_pixel: usize,
    border_pixmap: usize,
    border_pixel: usize,
    bit_gravity: i32,
    win_gravity: i32,
    backing_store: i32,
    backing_planes: usize,
    backing_pixel: usize,
    save_under: i32,
    event_mask: i64,
    do_not_propagate_mask: i64,
    override_redirect: i32,
    colormap: usize,
    cursor: usize,
}

pub struct PopupWindow(pub HostWindow);

impl PopupWindow {
    pub fn open(x: i32, y: i32, width: u32, height: u32) -> Option<Self> {
        let state = state()?;
        let window = create_window("", width, height, false)?;
        let xid = window.xid;
        let mut attributes = PopupAttributes { override_redirect: 1, ..Default::default() };
        unsafe {
            (state.lib.XChangeWindowAttributes)(state.display, xid, 1 << 9, &mut attributes);
            (state.lib.XMoveResizeWindow)(state.display, xid, x, y, width, height);
            (state.lib.XMapWindow)(state.display, xid);
            let pointer = (state.lib.XGrabPointer)(state.display, xid, 0, 0x4c, 1, 1, 0, 0, 0);
            if pointer != 0 {
                destroy_window(window);
                return None;
            }
            let keyboard = (state.lib.XGrabKeyboard)(state.display, xid, 0, 1, 1, 0);
            if keyboard != 0 {
                (state.lib.XUngrabPointer)(state.display, 0);
                destroy_window(window);
                return None;
            }
        }
        Some(Self(window))
    }
}

impl Drop for PopupWindow {
    fn drop(&mut self) {
        if let Some(state) = state() {
            unsafe {
                (state.lib.XUngrabKeyboard)(state.display, 0);
                (state.lib.XUngrabPointer)(state.display, 0);
            }
        }
        destroy_window(self.0);
    }
}

/// Captures the input that drives a modal OLE drag, including outside Mead windows.
pub struct DragCapture {
    root: usize,
}

impl DragCapture {
    pub fn open() -> Option<Self> {
        let state = state()?;
        unsafe {
            // Use the same X11 client as the initiating button press so this
            // grab can replace the server's implicit grab for that press.
            let status = (state.lib.XGrabPointer)(state.display, state.root, 0, 0x4c, 1, 1, 0, 0, 0);
            if status != 0 {
                return None;
            }
            if (state.lib.XGrabKeyboard)(state.display, state.root, 0, 1, 1, 0) != 0 {
                (state.lib.XUngrabPointer)(state.display, 0);
                flush(state);
                return None;
            }
        }
        Some(Self { root: state.root })
    }

    pub fn root(&self) -> usize {
        self.root
    }
}

impl Drop for DragCapture {
    fn drop(&mut self) {
        if let Some(state) = state() {
            unsafe {
                (state.lib.XUngrabKeyboard)(state.display, 0);
                (state.lib.XUngrabPointer)(state.display, 0);
                flush(state);
            }
        }
    }
}

static EVENT_WAKE: OnceLock<fn()> = OnceLock::new();
static EVENT_WAKE_INSTALLED: OnceLock<()> = OnceLock::new();

/// Wake message pumps when a synchronous Xlib request has queued input.
pub fn set_event_wake(wake: fn()) {
    EVENT_WAKE_INSTALLED.get_or_init(|| {
        if let Some(state) = state() {
            let _ = EVENT_WAKE.set(wake);
            unsafe { (state.lib.XSetAfterFunction)(state.display, after_request) };
        }
    });
}

unsafe extern "C" fn after_request(display: usize) -> i32 {
    if let (Some(wake), Some(state)) = (EVENT_WAKE.get(), STATE.get().and_then(Option::as_ref)) {
        const QUEUED_ALREADY: i32 = 0;
        if unsafe { (state.lib.XEventsQueued)(display, QUEUED_ALREADY) } > 0 {
            wake();
        }
    }
    0
}

fn flush(state: &X11State) {
    unsafe {
        (state.lib.XFlush)(state.display);
        after_request(state.display);
    }
}

fn sync_display(state: &X11State) {
    unsafe {
        (state.lib.XSync)(state.display, 0);
        after_request(state.display);
    }
}

/// Xlib can read input into its own queue while processing a synchronous reply.
pub fn input_pending() -> bool {
    state().is_some_and(|state| unsafe { (state.lib.XPending)(state.display) > 0 })
}

// Public XImage fields through the channel masks, in Xlib's native layout.
#[repr(C)]
struct XImage {
    width: i32,
    height: i32,
    xoffset: i32,
    format: i32,
    data: *mut u8,
    byte_order: i32,
    bitmap_unit: i32,
    bitmap_bit_order: i32,
    bitmap_pad: i32,
    depth: i32,
    bytes_per_line: i32,
    bits_per_pixel: i32,
    red_mask: usize,
    green_mask: usize,
    blue_mask: usize,
}

/// Upload tightly packed native-endian XRGB8888 pixels to a host window.
pub fn present_rgb(window: HostWindow, width: u32, height: u32, pixels: &[u32]) -> bool {
    let Some(state) = state() else { return false };
    let presented = upload_rgb(state, window.xid, width, height, pixels);
    if presented {
        flush(state);
    }
    presented
}

fn upload_rgb(state: &X11State, drawable: usize, width: u32, height: u32, pixels: &[u32]) -> bool {
    let Some(stride) = width.checked_mul(4).and_then(|n| i32::try_from(n).ok()) else { return false };
    if width == 0 || height == 0 || pixels.len() != width as usize * height as usize {
        return false;
    }
    unsafe {
        let lib = &state.lib;
        let visual = (lib.XDefaultVisual)(state.display, state.screen);
        let depth = (lib.XDefaultDepth)(state.display, state.screen);
        const Z_PIXMAP: i32 = 2;
        let image = (lib.XCreateImage)(state.display, visual, depth as u32, Z_PIXMAP, 0,
            pixels.as_ptr().cast_mut().cast(), width, height, 32, stride);
        if image.is_null() {
            return false;
        }
        // XPutImage copies the borrowed data before returning. XDestroyImage
        // would otherwise free that buffer along with the image descriptor.
        let compatible = (*image).bits_per_pixel == 32 && (*image).bytes_per_line == stride
            && (*image).byte_order == i32::from(cfg!(target_endian = "big"))
            && ((*image).red_mask, (*image).green_mask, (*image).blue_mask)
                == (0xff0000, 0x00ff00, 0x0000ff);
        if compatible {
            let gc = (lib.XDefaultGC)(state.display, state.screen);
            (lib.XPutImage)(state.display, drawable, gc, image, 0, 0, 0, 0, width, height);
        }
        (*image).data = std::ptr::null_mut();
        (lib.XDestroyImage)(image);
        compatible
    }
}

pub fn move_resize_window(window: HostWindow, x: i32, y: i32, width: u32, height: u32) {
    if let Some(state) = state() {
        unsafe {
            (state.lib.XMoveResizeWindow)(state.display, window.xid, x, y, width.max(1), height.max(1));
            flush(state);
        }
    }
}

pub fn show_window(window: HostWindow, visible: bool) {
    if let Some(state) = state() {
        unsafe {
            if visible {
                (state.lib.XMapWindow)(state.display, window.xid);
            } else {
                (state.lib.XUnmapWindow)(state.display, window.xid);
            }
            flush(state);
        }
    }
}

/// Update a window's title.
pub fn set_title(window: HostWindow, title: &str) {
    let Some(state) = state() else { return };
    let mut title_bytes = title.as_bytes().to_vec();
    title_bytes.push(0);
    unsafe { (state.lib.XStoreName)(state.display, window.xid, title_bytes.as_ptr()) };
    flush(state);
}

/// Flush pending X requests without blocking (keeps the window alive while
/// the guest spins its message loop).
pub fn pump() {
    let Some(state) = state() else { return };
    flush(state);
}

/// Request the desktop bell at its configured volume.
pub fn bell() -> bool {
    let Some(state) = state() else { return false };
    unsafe {
        (state.lib.XBell)(state.display, 0);
        flush(state);
    }
    true
}

/// Destroy a host window.
pub fn destroy_window(window: HostWindow) {
    let Some(state) = state() else { return };
    unsafe { (state.lib.XDestroyWindow)(state.display, window.xid) };
    flush(state);
}

/// Flush and block until the X server has processed everything.
pub fn sync() {
    let Some(state) = state() else { return };
    sync_display(state);
}

/// The screen and visual used when creating the X11 window.
pub fn default_visual_id() -> Option<(i32, usize)> {
    let state = state()?;
    let visual = unsafe { (state.lib.XDefaultVisual)(state.display, state.screen) };
    Some((state.screen, unsafe { (state.lib.XVisualIDFromVisual)(visual) }))
}

/// Free a buffer allocated by Xlib or GLX.
pub unsafe fn free_xlib(pointer: *mut std::ffi::c_void) {
    if let Some(state) = state() {
        unsafe { (state.lib.XFree)(pointer) };
    }
}

/// The display pointer for GPU backends (Vulkan xlib surface).
pub fn display_pointer() -> Option<usize> {
    state().map(|state| state.display)
}

/// Guest HWND token → host X11 window registry.
struct GuestWindow {
    host: HostWindow,
    frame: Option<RetainedFrame>,
}

struct RetainedFrame {
    pixmap: usize,
    width: u32,
    height: u32,
}

impl RetainedFrame {
    fn blit(&self, state: &X11State, window: HostWindow) {
        // The window clips the copy when it has shrunk. When it grows the
        // uncovered area keeps its background until the guest supplies a frame.
        unsafe {
            let gc = (state.lib.XDefaultGC)(state.display, state.screen);
            (state.lib.XCopyArea)(state.display, self.pixmap, window.xid, gc,
                0, 0, self.width, self.height, 0, 0);
            flush(state);
        }
    }
}

impl Drop for RetainedFrame {
    fn drop(&mut self) {
        if let Some(state) = state() {
            unsafe { (state.lib.XFreePixmap)(state.display, self.pixmap) };
        }
    }
}

static GUEST_WINDOWS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, GuestWindow>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Register a host window for a guest HWND token.
pub fn register_guest_window(hwnd: usize, host_window: HostWindow) {
    GUEST_WINDOWS.lock().unwrap().insert(hwnd, GuestWindow { host: host_window, frame: None });
}

/// The X11 window id backing a guest HWND token, or `None`.
pub fn window_xid(hwnd: usize) -> Option<usize> {
    GUEST_WINDOWS.lock().unwrap().get(&hwnd).map(|window| window.host.xid)
}

#[repr(C)]
struct XColor {
    pixel: usize,
    rgb: [u16; 3],
    flags: u8,
    pad: u8,
}

/// Set the pointer for the specified guest top-level windows. A missing
/// bitmap restores the cursor inherited from the X11 parent.
pub fn set_guest_cursor(
    handles: &[usize],
    bitmap: Option<([u32; 2], [u32; 2], &[u8], &[u8])>,
) {
    let Some(state) = state() else { return };
    let lib = &state.lib;
    let display = state.display;
    let cursor = if let Some(([width, height], [x, y], source, mask)) = bitmap {
        let length = (width as usize).div_ceil(8).checked_mul(height as usize);
        if length != Some(source.len()) || length != Some(mask.len())
            || x >= width || y >= height || width > u16::MAX.into() || height > u16::MAX.into()
        {
            return;
        }
        let source = unsafe { (lib.XCreateBitmapFromData)(display, state.root, source.as_ptr(), width, height) };
        if source == 0 {
            return;
        }
        let mask = unsafe { (lib.XCreateBitmapFromData)(display, state.root, mask.as_ptr(), width, height) };
        let cursor = if mask == 0 {
            0
        } else {
            let white = XColor { pixel: 0, rgb: [u16::MAX; 3], flags: 0, pad: 0 };
            let black = XColor { pixel: 0, rgb: [0; 3], flags: 0, pad: 0 };
            let cursor = unsafe { (lib.XCreatePixmapCursor)(display, source, mask, &white, &black, x, y) };
            unsafe { (lib.XFreePixmap)(display, mask) };
            cursor
        };
        unsafe { (lib.XFreePixmap)(display, source) };
        if cursor == 0 {
            return;
        }
        cursor
    } else {
        0
    };
    define_guest_cursor(state, handles, cursor);
}

pub fn set_guest_font_cursor(handles: &[usize], shape: u32) {
    let Some(state) = state() else { return };
    let cursor = unsafe { (state.lib.XCreateFontCursor)(state.display, shape) };
    if cursor != 0 {
        define_guest_cursor(state, handles, cursor);
    }
}

fn define_guest_cursor(state: &X11State, handles: &[usize], cursor: usize) {
    let windows = GUEST_WINDOWS.lock().unwrap();
    let lib = &state.lib;
    let display = state.display;
    for handle in handles {
        if let Some(window) = windows.get(handle) {
            unsafe { (lib.XDefineCursor)(display, window.host.xid, cursor) };
        }
    }
    if cursor != 0 {
        // The server retains the cursor for every window that references it.
        unsafe { (lib.XFreeCursor)(display, cursor) };
    }
    flush(state);
}

/// Request uniform opacity from the X11 compositor.
pub fn set_guest_window_opacity(hwnd: usize, alpha: u8) {
    let Some(state) = state() else { return };
    let windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get(&hwnd) else { return };
    let xid = window.host.xid;
    unsafe {
        let property = (state.lib.XInternAtom)(
            state.display, c"_NET_WM_WINDOW_OPACITY".as_ptr().cast(), 0,
        );
        if alpha == 255 {
            (state.lib.XDeleteProperty)(state.display, xid, property);
        } else {
            // Xlib expects a C long per element, even for format-32 properties.
            let opacity = (u32::from(alpha) * 0x0101_0101) as std::ffi::c_ulong;
            const XA_CARDINAL: usize = 6;
            (state.lib.XChangeProperty)(
                state.display, xid, property, XA_CARDINAL, 32, 0,
                std::ptr::from_ref(&opacity).cast(), 1,
            );
        }
        flush(state);
    }
}

/// Request a dark window frame from window managers that honor GTK theme hints.
pub fn set_guest_window_dark_frame(hwnd: usize, dark: bool) {
    let Some(state) = state() else { return };
    let windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get(&hwnd) else { return };
    let xid = window.host.xid;
    unsafe {
        let atom = |name: &std::ffi::CStr| {
            (state.lib.XInternAtom)(state.display, name.as_ptr().cast(), 0)
        };
        let property = atom(c"_GTK_THEME_VARIANT");
        if dark {
            (state.lib.XChangeProperty)(
                state.display, xid, property, atom(c"UTF8_STRING"), 8, 0,
                b"dark".as_ptr(), 4,
            );
        } else {
            (state.lib.XDeleteProperty)(state.display, xid, property);
        }
        flush(state);
    }
}

pub fn set_guest_window_blur(hwnd: usize, region: Option<&[[i32; 4]]>) -> bool {
    let Some(state) = state() else { return false };
    let windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get(&hwnd) else { return false };
    let xid = window.host.xid;
    unsafe {
        let property = (state.lib.XInternAtom)(
            state.display, c"_KDE_NET_WM_BLUR_BEHIND_REGION".as_ptr().cast(), 0,
        );
        if let Some(rectangles) = region {
            let coordinates: Vec<std::ffi::c_long> = rectangles.iter()
                .flat_map(|&[left, top, right, bottom]| {
                    [left, top, right.saturating_sub(left), bottom.saturating_sub(top)]
                        .map(std::ffi::c_long::from)
                }).collect();
            let Ok(count) = i32::try_from(coordinates.len()) else { return false };
            const XA_CARDINAL: usize = 6;
            // An empty property requests blur for the entire window.
            (state.lib.XChangeProperty)(
                state.display, xid, property, XA_CARDINAL, 32, 0,
                coordinates.as_ptr().cast(), count,
            );
        } else {
            (state.lib.XDeleteProperty)(state.display, xid, property);
        }
        flush(state);
    }
    true
}

/// Set the X11 bounding shape for a top-level guest window.
pub fn set_guest_window_shape(hwnd: usize, shape: Option<Option<[i32; 4]>>) -> bool {
    apply_guest_window_shape(hwnd, shape, None)
}

pub fn set_guest_window_bitmap_shape(hwnd: usize, width: u32, height: u32, mask: &[u8]) -> bool {
    if width == 0 || height == 0 || width > u16::MAX.into() || height > u16::MAX.into()
        || (width as usize).div_ceil(8).checked_mul(height as usize) != Some(mask.len())
    {
        return false;
    }
    apply_guest_window_shape(hwnd, None, Some((width, height, mask)))
}

fn apply_guest_window_shape(
    hwnd: usize, shape: Option<Option<[i32; 4]>>, bitmap: Option<(u32, u32, &[u8])>,
) -> bool {
    #[repr(C)]
    struct Rectangle {
        x: i16,
        y: i16,
        width: u16,
        height: u16,
    }
    struct Shape {
        query: unsafe extern "C" fn(usize, *mut i32, *mut i32) -> i32,
        rectangles: unsafe extern "C" fn(usize, usize, i32, i32, i32, *const Rectangle, i32, i32, i32),
        mask: unsafe extern "C" fn(usize, usize, i32, i32, i32, usize, i32),
    }
    static SHAPE: OnceLock<Option<Shape>> = OnceLock::new();

    let Some(xid) = window_xid(hwnd) else { return true };
    let Some(state) = state() else { return true };
    let Some(extension) = SHAPE.get_or_init(|| {
        let library = HostLibrary::load("libXext.so.6")?;
        Some(Shape {
            query: transmute_symbol(&library, "XShapeQueryExtension")?,
            rectangles: transmute_symbol(&library, "XShapeCombineRectangles")?,
            mask: transmute_symbol(&library, "XShapeCombineMask")?,
        })
    }) else { return false };
    let (mut event, mut error) = (0, 0);
    if unsafe { (extension.query)(state.display, &mut event, &mut error) } == 0 {
        return false;
    }
    const BOUNDING: i32 = 0;
    const SET: i32 = 0;
    if let Some((width, height, bits)) = bitmap {
        let pixmap = unsafe {
            (state.lib.XCreateBitmapFromData)(state.display, state.root, bits.as_ptr(), width, height)
        };
        if pixmap == 0 {
            return false;
        }
        unsafe {
            (extension.mask)(state.display, xid, BOUNDING, 0, 0, pixmap, SET);
            (state.lib.XFreePixmap)(state.display, pixmap);
            flush(state);
        }
        return true;
    }
    match shape {
        None => unsafe { (extension.mask)(state.display, xid, BOUNDING, 0, 0, 0, SET) },
        Some(rect) => {
            let (mut x_offset, mut y_offset, mut count) = (0, 0, 0);
            let mut rectangle = Rectangle { x: 0, y: 0, width: 0, height: 0 };
            if let Some([left, top, right, bottom]) = rect {
                let Ok(x) = i16::try_from(left) else { return false };
                let Ok(y) = i16::try_from(top) else { return false };
                let Ok(width) = u16::try_from(right.saturating_sub(left)) else { return false };
                let Ok(height) = u16::try_from(bottom.saturating_sub(top)) else { return false };
                (x_offset, y_offset, count) = (i32::from(x), i32::from(y), 1);
                rectangle.width = width;
                rectangle.height = height;
            }
            unsafe {
                (extension.rectangles)(
                    state.display, xid, BOUNDING, x_offset, y_offset, &rectangle, count, SET, 0,
                )
            };
        }
    }
    flush(state);
    true
}

/// The current display power, if this server exposes DPMS state.
pub fn monitor_power_on() -> Option<bool> {
    type Info = unsafe extern "C" fn(usize, *mut u16, *mut u8) -> i32;
    type Query = unsafe extern "C" fn(usize, *mut i32, *mut i32) -> i32;
    type Capable = unsafe extern "C" fn(usize) -> i32;
    static DPMS: OnceLock<Option<Info>> = OnceLock::new();
    let state = state()?;
    let info = DPMS.get_or_init(|| {
        let library = HostLibrary::load("libXext.so.6")?;
        let query: Query = transmute_symbol(&library, "DPMSQueryExtension")?;
        let capable: Capable = transmute_symbol(&library, "DPMSCapable")?;
        let (mut event, mut error) = (0, 0);
        if unsafe { query(state.display, &mut event, &mut error) == 0 || capable(state.display) == 0 } {
            return None;
        }
        transmute_symbol(&library, "DPMSInfo")
    }).as_ref()?;
    let (mut level, mut enabled) = (0, 0);
    if unsafe { info(state.display, &mut level, &mut enabled) } == 0 {
        return None;
    }
    Some(enabled == 0 || level == 0)
}

pub fn minimize_window(window: HostWindow) {
    if let Some(state) = state() {
        unsafe {
            (state.lib.XIconifyWindow)(state.display, window.xid, state.screen);
            flush(state);
        }
    }
}

fn focused_xid(state: &X11State) -> Option<usize> {
    let mut xid = 0;
    let mut revert_to = 0;
    let result = unsafe { (state.lib.XGetInputFocus)(state.display, &mut xid, &mut revert_to) };
    (result != 0 && xid > 1).then_some(xid)
}

/// Return the focused X11 window if it belongs to this guest.
pub fn focused_guest_window() -> Option<usize> {
    hwnd_for_xid(focused_xid(state()?)?)
}

const ASFW_ANY: u32 = u32::MAX;
const XA_CARDINAL: usize = 6;
static LAST_INPUT_TIME: AtomicU32 = AtomicU32::new(0);
static LOCAL_GRANTOR: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct ForegroundGrant {
    owner: usize,
    pid: u32,
    timestamp: u32,
}

impl ForegroundGrant {
    fn read(values: &[usize]) -> Option<Self> {
        let [owner, pid, timestamp] = *values else { return None };
        Some(Self { owner, pid: pid as u32, timestamp: timestamp as u32 })
    }

    fn permits(self, focus: usize, pid: u32) -> bool {
        self.owner == focus && focus > 1 && (self.pid == pid || self.pid == ASFW_ANY)
    }
}

fn foreground_grant(state: &X11State) -> Option<ForegroundGrant> {
    read_property(state, state.root, state.foreground_grant, XA_CARDINAL, 4, ForegroundGrant::read)
        .flatten()
}

/// Share the caller's current X11 activation context with another Mead process.
pub fn allow_guest_foreground(pid: u32) -> bool {
    let Some(state) = state() else { return false };
    let Some(owner) = focused_xid(state) else { return false };
    let current_pid = std::process::id();
    let delegated = if hwnd_for_xid(owner).is_some() {
        None
    } else {
        let Some(grant) = foreground_grant(state).filter(|grant| grant.permits(owner, current_pid)) else {
            return false;
        };
        Some(grant)
    };
    let timestamp = delegated.map_or_else(|| LAST_INPUT_TIME.load(Ordering::Relaxed), |grant| grant.timestamp);
    let values = [owner, pid as usize, timestamp as usize];
    unsafe {
        (state.lib.XChangeProperty)(
            state.display, state.root, state.foreground_grant, XA_CARDINAL, 32, 0,
            values.as_ptr().cast(), values.len() as i32,
        );
        flush(state);
    }
    if delegated.is_none() {
        LOCAL_GRANTOR.store(owner, Ordering::Release);
    }
    true
}

fn expire_foreground_grant(state: &X11State, focus_lost: Option<usize>) {
    let owner = LOCAL_GRANTOR.load(Ordering::Acquire);
    if owner == 0 || focus_lost.is_some_and(|xid| xid != owner) {
        return;
    }
    if let Some(grant) = foreground_grant(state).filter(|grant| grant.owner == owner) {
        if focus_lost.is_none() && grant.pid == std::process::id() {
            return;
        }
        unsafe {
            (state.lib.XDeleteProperty)(state.display, state.root, state.foreground_grant);
            flush(state);
        }
    }
    LOCAL_GRANTOR.store(0, Ordering::Release);
}

pub fn pointer_state() -> Option<([i32; 2], u32)> {
    let state = state()?;
    let (mut root, mut child, mut x, mut y, mut window_x, mut window_y, mut mask) =
        (0, 0, 0, 0, 0, 0, 0);
    let on_screen = unsafe {
        (state.lib.XQueryPointer)(state.display, state.root, &mut root, &mut child,
            &mut x, &mut y, &mut window_x, &mut window_y, &mut mask)
    };
    (on_screen != 0).then_some(([x, y], mask))
}

pub fn set_pointer_position([x, y]: [i32; 2]) -> bool {
    let Some(state) = state() else { return false };
    unsafe {
        (state.lib.XWarpPointer)(state.display, 0, state.root, 0, 0, 0, 0, x, y);
        flush(state);
    }
    true
}

pub fn pointer_position() -> Option<[i32; 2]> {
    pointer_state().map(|(point, _)| point)
}

pub fn request_guest_activation(hwnd: usize) -> bool {
    let Some(xid) = window_xid(hwnd) else { return false };
    let Some(state) = state() else { return false };
    let focus = focused_xid(state);
    if focus == Some(xid) {
        return true;
    }
    let grant = focus.and_then(|focus| {
        foreground_grant(state).filter(|grant| grant.permits(focus, std::process::id()))
    });
    let atom = unsafe {
        (state.lib.XInternAtom)(state.display, c"_NET_ACTIVE_WINDOW".as_ptr().cast(), 1)
    };
    let (timestamp, active) = grant.map_or((0, 0), |grant| (grant.timestamp, grant.owner));
    send_wm_message(state, xid, atom, [1, i64::from(timestamp), active as i64, 0, 0])
}

pub fn raise_guest_window(hwnd: usize) {
    let Some(state) = state() else { return };
    let windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get(&hwnd) else { return };
    unsafe {
        (state.lib.XRaiseWindow)(state.display, window.host.xid);
        flush(state);
    }
}

pub fn set_guest_maximized(window: HostWindow, maximized: bool) -> bool {
    let Some(state) = state() else { return false };
    let [vertical, horizontal] = state.maximize_atoms;
    send_wm_message(state, window.xid, state.net_wm_state,
        [i64::from(maximized), vertical as i64, horizontal as i64, 1, 0])
}

pub fn set_guest_window_attention(hwnd: usize, attention: bool) -> bool {
    let Some(xid) = window_xid(hwnd) else { return false };
    let Some(state) = state() else { return false };
    send_wm_message(
        state,
        xid,
        state.net_wm_state,
        [i64::from(attention), state.demands_attention as i64, 0, 1, 0],
    )
}

/// Request docking of a small XEmbed window into the current X11 tray.
pub fn create_tray_icon() -> Option<HostWindow> {
    let state = state()?;
    let selection = std::ffi::CString::new(format!("_NET_SYSTEM_TRAY_S{}", state.screen)).ok()?;
    let atom = |name: &std::ffi::CStr| unsafe {
        (state.lib.XInternAtom)(state.display, name.as_ptr().cast(), 0)
    };
    let manager = unsafe { (state.lib.XGetSelectionOwner)(state.display, atom(&selection)) };
    if manager == 0 {
        return None;
    }
    let window = create_window("", 24, 24, false)?;
    let xembed = atom(c"_XEMBED_INFO");
    let mapped = [0usize, 1]; // XEmbed version zero, XEMBED_MAPPED.
    unsafe {
        (state.lib.XChangeProperty)(state.display, window.xid, xembed, xembed, 32, 0,
            mapped.as_ptr().cast(), 2);
    }
    if !send_client_message(state, manager, 0, manager, atom(c"_NET_SYSTEM_TRAY_OPCODE"),
        [0, 0, window.xid as i64, 0, 0])
    {
        destroy_window(window);
        return None;
    }
    Some(window)
}

pub fn set_tray_icon_visible(window: HostWindow, visible: bool) {
    let Some(state) = state() else { return };
    let xembed = unsafe { (state.lib.XInternAtom)(state.display, c"_XEMBED_INFO".as_ptr().cast(), 0) };
    let mapped = [0usize, usize::from(visible)];
    unsafe {
        (state.lib.XChangeProperty)(state.display, window.xid, xembed, xembed, 32, 0,
            mapped.as_ptr().cast(), 2);
        flush(state);
    }
}

pub fn tray_icon_geometry(window: HostWindow) -> Option<[i32; 4]> {
    drawable_geometry(state()?, window.xid)
}

pub fn guest_frame_bounds(hwnd: usize) -> Option<[i32; 4]> {
    let state = state()?;
    let windows = GUEST_WINDOWS.lock().unwrap();
    let xid = windows.get(&hwnd)?.host.xid;
    let [left, top, right, bottom] = drawable_geometry(state, xid)?;
    let property = unsafe {
        (state.lib.XInternAtom)(state.display, c"_NET_FRAME_EXTENTS".as_ptr().cast(), 1)
    };
    let extents = if property == 0 {
        None
    } else {
        read_property(state, xid, property, XA_CARDINAL, 4, |values| {
            let [left, right, top, bottom] = *values else { return None };
            let as_i32 = |value| i32::try_from(value).ok();
            Some([as_i32(left)?, as_i32(top)?, as_i32(right)?, as_i32(bottom)?])
        }).flatten()
    }.unwrap_or([0; 4]);
    Some([
        left.saturating_sub(extents[0]),
        top.saturating_sub(extents[1]),
        right.saturating_add(extents[2]),
        bottom.saturating_add(extents[3]),
    ])
}

fn drawable_geometry(state: &X11State, xid: usize) -> Option<[i32; 4]> {
    let (mut root, mut x, mut y, mut width, mut height, mut border, mut depth) = (0, 0, 0, 0, 0, 0, 0);
    let mut child = 0;
    unsafe {
        if (state.lib.XGetGeometry)(state.display, xid, &mut root, &mut x, &mut y,
            &mut width, &mut height, &mut border, &mut depth) == 0
            || (state.lib.XTranslateCoordinates)(state.display, xid, root, 0, 0, &mut x, &mut y,
                &mut child) == 0
        {
            return None;
        }
    }
    Some([x, y, x.saturating_add(width as i32), y.saturating_add(height as i32)])
}

fn send_wm_message(state: &X11State, xid: usize, message_type: usize, data: [i64; 5]) -> bool {
    send_client_message(state, state.root, (1 << 19) | (1 << 20), xid, message_type, data)
}

fn send_client_message(
    state: &X11State, target: usize, mask: i64, xid: usize, message_type: usize, data: [i64; 5],
) -> bool {
    #[repr(C)]
    struct ClientMessage {
        kind: i32,
        serial: usize,
        send_event: i32,
        display: usize,
        window: usize,
        message_type: usize,
        format: i32,
        data: [i64; 5],
        padding: [usize; 12],
    }
    const _: () = assert!(std::mem::size_of::<ClientMessage>() == 192);
    if message_type == 0 {
        return false;
    }
    let mut message = ClientMessage {
        kind: 33, // ClientMessage
        serial: 0,
        send_event: 0,
        display: state.display,
        window: xid,
        message_type,
        format: 32,
        data,
        padding: [0; 12],
    };
    let sent = unsafe {
        let sent = (state.lib.XSendEvent)(state.display, target, 0, mask,
            std::ptr::from_mut(&mut message).cast());
        flush(state);
        sent
    };
    sent != 0
}

/// Present a frame and retain it for host exposures.
pub fn present_guest_rgb(hwnd: usize, width: u32, height: u32, pixels: &[u32]) -> bool {
    let mut windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get_mut(&hwnd) else { return false };
    let Some(state) = state() else { return false };
    if width == 0 || height == 0 {
        return false;
    }
    let pixmap = unsafe {
        let depth = (state.lib.XDefaultDepth)(state.display, state.screen);
        (state.lib.XCreatePixmap)(state.display, window.host.xid, width, height, depth as u32)
    };
    if pixmap == 0 {
        return false;
    }
    let frame = RetainedFrame { pixmap, width, height };
    if !upload_rgb(state, frame.pixmap, width, height, pixels) {
        return false;
    }
    frame.blit(state, window.host);
    window.frame = Some(frame);
    true
}

/// Restore the last GPU frame without repeating it as an X11 background.
pub fn restore_guest_frame(hwnd: usize) {
    let windows = GUEST_WINDOWS.lock().unwrap();
    let Some(window) = windows.get(&hwnd) else { return };
    if let (Some(state), Some(frame)) = (state(), window.frame.as_ref()) {
        frame.blit(state, window.host);
    }
}

/// Forget a guest HWND token (window destroyed).
pub fn unregister_guest_window(hwnd: usize) {
    if let Some(window) = GUEST_WINDOWS.lock().unwrap().remove(&hwnd) {
        if let Some(state) = state() {
            expire_foreground_grant(state, Some(window.host.xid));
        }
        destroy_window(window.host);
    }
}

/// The kind of raw host input event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEventKind {
    /// The user clicked the close button (WM_DELETE_WINDOW).
    CloseRequested,
    Destroyed,
    MouseDown { timestamp: u32, screen: [i32; 2] },
    MouseUp { timestamp: u32, screen: [i32; 2] },
    MouseMove { timestamp: u32, screen: [i32; 2] },
    KeyDown { text: Option<char>, shift: bool, control: bool, alt: bool },
    KeyUp { alt: bool },
    Focus(bool),
    Expose,
    VisibilityChanged,
    Minimized(bool),
    Maximized(bool),
    Resize { width: u32, height: u32 },
}

/// One translated host input event, ready for the guest message queue.
#[derive(Debug, Clone, Copy)]
pub struct HostEvent {
    /// The kind of event.
    pub kind: HostEventKind,
    /// The X11 window id the event targeted.
    pub xid: usize,
    /// Virtual-key code for `KeyDown`/`KeyUp`, X11 button number otherwise.
    pub param: u32,
    /// Client-relative pointer position (mouse events only).
    pub x: i32,
    /// Client-relative pointer position (mouse events only).
    pub y: i32,
    pub modifiers: u32,
}

/// X11 event types mead translates.
const X_KEY_PRESS: i32 = 2;
const X_KEY_RELEASE: i32 = 3;
const X_BUTTON_PRESS: i32 = 4;
const X_BUTTON_RELEASE: i32 = 5;
const X_MOTION_NOTIFY: i32 = 6;
const X_FOCUS_IN: i32 = 9;
const X_FOCUS_OUT: i32 = 10;
const X_EXPOSE: i32 = 12;
const X_VISIBILITY_NOTIFY: i32 = 15;
const X_UNMAP_NOTIFY: i32 = 18;
const X_MAP_NOTIFY: i32 = 19;
const X_PROPERTY_NOTIFY: i32 = 28;
const X_CONFIGURE_NOTIFY: i32 = 22;
const X_CLIENT_MESSAGE: i32 = 33;

/// `XKeyEvent`/`XButtonEvent` field offsets inside a 192-byte `XEvent` (x86-64).
const OFFSET_X: usize = 64;
const OFFSET_Y: usize = 68;
const OFFSET_X_ROOT: usize = 72;
const OFFSET_Y_ROOT: usize = 76;
const OFFSET_STATE_BUTTON: usize = 84;

fn little_i32(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

fn little_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
}

fn little_usize(bytes: &[u8], offset: usize) -> usize {
    usize::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap_or([0; 8]))
}

/// Map a keyboard keysym to a Windows virtual-key code. Unmapped keysyms
/// become `0` (the guest's default handling applies).
fn keysym_to_virtual_key(keysym: u64) -> u32 {
    match keysym {
        0xFF1B => 0x1B,  // Escape
        0xFF0D | 0xFF8D => 0x0D, // Return / keypad Enter
        0xFFAA..=0xFFAF => (keysym - 0xFFAA) as u32 + 0x6A,
        0xFFB0..=0xFFB9 => (keysym - 0xFFB0) as u32 + 0x60,
        0xFF08 => 0x08,  // BackSpace
        0xFF09 => 0x09,  // Tab
        0xFFE1 | 0xFFE2 => 0x10, // Shift
        0xFFE3 | 0xFFE4 => 0x11, // Control
        0xFFE9 | 0xFFEA => 0x12, // Alt
        0xFF50 => 0x24,  // Home
        0xFF51 => 0x25,  // Left
        0xFF52 => 0x26,  // Up
        0xFF53 => 0x27,  // Right
        0xFF54 => 0x28,  // Down
        0xFF55 => 0x21,  // Prior
        0xFF56 => 0x22,  // Next
        0xFF57 => 0x23,  // End
        0xFF63 => 0x2D,  // Insert
        0xFFFF => 0x2E,  // Delete
        0xFFBE..=0xFFC9 => (keysym - 0xFFBE) as u32 + 0x70, // F1..F10
        0x3B => 0xBA, // VK_OEM_1
        0x3D => 0xBB, // VK_OEM_PLUS
        0x2C => 0xBC, // VK_OEM_COMMA
        0x2D => 0xBD, // VK_OEM_MINUS
        0x2E => 0xBE, // VK_OEM_PERIOD
        0x2F => 0xBF, // VK_OEM_2
        0x60 => 0xC0, // VK_OEM_3
        0x5B => 0xDB, // VK_OEM_4
        0x5C => 0xDC, // VK_OEM_5
        0x5D => 0xDD, // VK_OEM_6
        0x27 => 0xDE, // VK_OEM_7
        0x0061..=0x007A => keysym as u32 - 0x20, // VK_A through VK_Z
        0x0020..=0x007E => keysym as u32,
        _ => 0,
    }
}

fn read_guest_property<T>(
    state: &X11State, xid: usize, property: usize, kind: usize, limit: i64,
    read: impl FnOnce(&[usize]) -> T,
) -> Option<T> {
    // Keep the window registered for the property query.
    let windows = GUEST_WINDOWS.lock().unwrap();
    if !windows.values().any(|window| window.host.xid == xid) {
        return None;
    }
    read_property(state, xid, property, kind, limit, read)
}

fn read_property<T>(
    state: &X11State, xid: usize, property: usize, kind: usize, limit: i64,
    read: impl FnOnce(&[usize]) -> T,
) -> Option<T> {
    let (mut actual, mut format, mut count, mut remaining) = (0, 0, 0, 0);
    let mut value = std::ptr::null_mut();
    let status = unsafe {
        (state.lib.XGetWindowProperty)(
            state.display, xid, property, 0, limit, 0, kind,
            &mut actual, &mut format, &mut count, &mut remaining, &mut value,
        )
    };
    if value.is_null() {
        return None;
    }
    let result = (status == 0 && actual == kind && format == 32 && count <= limit as usize)
        .then(|| read(unsafe { std::slice::from_raw_parts(value.cast::<usize>(), count) }));
    unsafe { (state.lib.XFree)(value.cast()) };
    result
}

fn guest_minimized(state: &X11State, xid: usize) -> Option<bool> {
    read_guest_property(state, xid, state.wm_state, state.wm_state, 1, |values| {
        match values {
            [1] => Some(false), // NormalState
            [3] => Some(true),  // IconicState
            _ => None,
        }
    }).flatten()
}

/// File descriptor used to wait for X11 traffic.
pub fn connection_fd() -> Option<i32> {
    let state = state()?;
    Some(unsafe { (state.lib.XConnectionNumber)(state.display) })
}

/// Drain and translate pending X11 events without blocking.
pub fn poll_events() -> Vec<HostEvent> {
    let Some(state) = state() else {
        return Vec::new();
    };
    let mut events = Vec::new();
    let mut event = [0u8; 192];
    unsafe {
        loop {
            // Another message pump can wake on the same X11 descriptor. Keep
            // the pending check and removal together so XNextEvent cannot block.
            static EVENT_READ: std::sync::Mutex<()> = std::sync::Mutex::new(());
            {
                let _guard = EVENT_READ.lock().unwrap();
                if (state.lib.XPending)(state.display) <= 0 {
                    break;
                }
                (state.lib.XNextEvent)(state.display, event.as_mut_ptr());
            }
            let event_type = little_i32(&event, 0);
            let xid = little_usize(&event, 32);
            // XKeyEvent, XButtonEvent and XMotionEvent share the Time field.
            if little_i32(&event, 16) == 0
                && matches!(event_type, X_KEY_PRESS | X_KEY_RELEASE | X_BUTTON_PRESS | X_BUTTON_RELEASE | X_MOTION_NOTIFY)
            {
                LAST_INPUT_TIME.store(little_u32(&event, 56), Ordering::Relaxed);
                expire_foreground_grant(state, None);
            }
            match event_type {
                X_KEY_PRESS | X_KEY_RELEASE => {
                    let keysym = (state.lib.XLookupKeysym)(event.as_ptr(), 0);
                    let modifiers = little_u32(&event, 80);
                    let alt = modifiers & 8 != 0; // X11 Mod1
                    let kind = if event_type == X_KEY_PRESS {
                        let mut effective_modifiers = 0;
                        let mut symbol = keysym;
                        (state.lib.XkbLookupKeySym)(state.display, little_u32(&event, 84) as u8,
                            modifiers, &mut effective_modifiers, &mut symbol);
                        let text = if modifiers & (4 | 8) == 0 {
                            match symbol {
                                0xff0d | 0xff8d => Some('\r'),
                                0xff09 => Some('\t'),
                                0xffaa..=0xffaf => Some(b"*+,-./"[(symbol - 0xffaa) as usize] as char),
                                0xffb0..=0xffb9 => Some((b'0' + (symbol - 0xffb0) as u8) as char),
                                0x20..=0x7e | 0xa0..=0xff => char::from_u32(symbol as u32),
                                0x01000100..=0x0110ffff => char::from_u32(symbol as u32 & 0xffffff),
                                _ => None,
                            }
                        } else {
                            None
                        };
                        HostEventKind::KeyDown { text, shift: modifiers & 1 != 0, control: modifiers & 4 != 0, alt }
                    } else {
                        HostEventKind::KeyUp { alt }
                    };
                    events.push(HostEvent {
                        kind,
                        xid,
                        param: keysym_to_virtual_key(keysym),
                        x: 0,
                        y: 0,
                        modifiers,
                    });
                }
                X_FOCUS_IN | X_FOCUS_OUT => {
                    // Ignore focus changes caused solely by grabs or movement
                    // between a top-level window and one of its descendants.
                    let mode = little_i32(&event, 40);
                    let detail = little_i32(&event, 44);
                    if matches!(mode, 0 | 3) && detail != 2 {
                        if event_type == X_FOCUS_OUT {
                            expire_foreground_grant(state, Some(xid));
                        }
                        events.push(HostEvent {
                            kind: HostEventKind::Focus(event_type == X_FOCUS_IN),
                            xid,
                            param: 0,
                            x: 0,
                            y: 0,
                            modifiers: 0,
                        });
                    }
                }
                X_BUTTON_PRESS | X_BUTTON_RELEASE => {
                    let screen = [little_i32(&event, OFFSET_X_ROOT), little_i32(&event, OFFSET_Y_ROOT)];
                    let kind = if event_type == X_BUTTON_PRESS {
                        HostEventKind::MouseDown { timestamp: little_u32(&event, 56), screen }
                    } else {
                        HostEventKind::MouseUp { timestamp: little_u32(&event, 56), screen }
                    };
                    events.push(HostEvent {
                        kind,
                        xid,
                        param: little_u32(&event, OFFSET_STATE_BUTTON),
                        x: little_i32(&event, OFFSET_X),
                        y: little_i32(&event, OFFSET_Y),
                        modifiers: little_u32(&event, 80),
                    });
                }
                X_MOTION_NOTIFY => events.push(HostEvent {
                    kind: HostEventKind::MouseMove {
                        timestamp: little_u32(&event, 56),
                        screen: [little_i32(&event, OFFSET_X_ROOT), little_i32(&event, OFFSET_Y_ROOT)],
                    },
                    xid,
                    param: 0,
                    x: little_i32(&event, OFFSET_X),
                    y: little_i32(&event, OFFSET_Y),
                        modifiers: little_u32(&event, 80),
                }),
                17 => events.push(HostEvent { // DestroyNotify
                    kind: HostEventKind::Destroyed, xid: little_usize(&event, 40), param: 0,
                    x: 0, y: 0, modifiers: 0,
                }),
                X_VISIBILITY_NOTIFY | X_UNMAP_NOTIFY | X_MAP_NOTIFY => {
                    let xid = if event_type == X_VISIBILITY_NOTIFY { xid } else { little_usize(&event, 40) };
                    events.push(HostEvent {
                        kind: HostEventKind::VisibilityChanged, xid, param: 0, x: 0, y: 0, modifiers: 0,
                    });
                }
                X_PROPERTY_NOTIFY if little_usize(&event, 40) == state.wm_state => {
                    if let Some(minimized) = guest_minimized(state, xid) {
                        events.push(HostEvent {
                            kind: HostEventKind::Minimized(minimized),
                            xid, param: 0, x: 0, y: 0, modifiers: 0,
                        });
                    }
                }
                X_PROPERTY_NOTIFY if little_usize(&event, 40) == state.net_wm_state => {
                    const XA_ATOM: usize = 4;
                    let removed = little_i32(&event, 56) == 1; // PropertyDelete
                    let maximized = if removed { Some(false) } else {
                        read_guest_property(state, xid, state.net_wm_state, XA_ATOM, 64, |values| {
                            state.maximize_atoms.iter().all(|atom| values.contains(atom))
                        })
                    };
                    if let Some(maximized) = maximized {
                        events.push(HostEvent {
                            kind: HostEventKind::Maximized(maximized),
                            xid, param: 0, x: 0, y: 0, modifiers: 0,
                        });
                    }
                }
                X_EXPOSE | X_CONFIGURE_NOTIFY => {
                    let (xid, kind) = if event_type == X_EXPOSE {
                        (xid, HostEventKind::Expose)
                    } else {
                        (little_usize(&event, 40), HostEventKind::Resize {
                            width: little_u32(&event, 56),
                            height: little_u32(&event, 60),
                        })
                    };
                    events.push(HostEvent { kind, xid, param: 0, x: 0, y: 0, modifiers: 0 });
                }
                X_CLIENT_MESSAGE => {
                    let message_type = little_usize(&event, 40);
                    let format = little_i32(&event, 48);
                    let protocol = little_usize(&event, 56) as u32 as usize;
                    if message_type == state.wm_protocols
                        && format == 32
                        && protocol == state.wm_delete_window
                        && xid != 0
                    {
                        events.push(HostEvent {
                            kind: HostEventKind::CloseRequested,
                            xid,
                            param: 0,
                            x: 0,
                            y: 0,
                        modifiers: 0,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    events
}

/// The guest HWND token whose host X11 window is `xid`, if any.
pub fn hwnd_for_xid(xid: usize) -> Option<usize> {
    GUEST_WINDOWS
        .lock()
        .unwrap()
        .iter()
        .find_map(|(hwnd, window)| (window.host.xid == xid).then_some(*hwnd))
}

/// Whether any guest window has a host X11 representation.
///
/// `GetMessageW` blocks for input only while this is true; message-only
/// windows (like winit's event target) have no host window and keep the
/// non-blocking fallback behavior.
pub fn has_guest_windows() -> bool {
    !GUEST_WINDOWS.lock().unwrap().is_empty()
}

pub fn sync_guest_frames() {
    if let Some(state) = state() {
        sync_display(state);
    }
}

/// Compose opaque retained window surfaces into a new retained frame.
#[derive(Debug, PartialEq)]
pub struct CompositionLayer {
    pub source: usize,
    pub offset: [i32; 2],
    pub clip: Option<[i32; 4]>,
    pub rounded_clips: Vec<RoundedClip>,
    pub mode: CompositionMode,
    pub sample_offset: [f32; 2],
    pub soft_border: Option<SoftBorder>,
}

#[derive(Debug, PartialEq)]
pub struct SoftBorder {
    pub origin: [f32; 2],
    pub clip: Option<[f32; 4]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompositionMode {
    SourceOver,
    Invert,
    Subtract,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RoundedClip {
    pub bounds: [f32; 4],
    pub radii: [[f32; 2]; 4],
}

impl RoundedClip {
    pub fn horizontal_span(&self, row: i64) -> (i64, i64) {
        let (left, right) = self.span_at(row as f32 + 0.5);
        ((left - 0.5).ceil() as i64, (right - 0.5).ceil() as i64)
    }

    fn span_at(&self, y: f32) -> (f32, f32) {
        let [left, top, right, bottom] = self.bounds;
        let inset = |[top_rx, top_ry]: [f32; 2], [bottom_rx, bottom_ry]: [f32; 2]| {
            let (rx, ry, distance) = if y < top + top_ry {
                (top_rx, top_ry, top + top_ry - y)
            } else if y > bottom - bottom_ry {
                (bottom_rx, bottom_ry, y - (bottom - bottom_ry))
            } else {
                return 0.0;
            };
            if ry == 0.0 { return 0.0; }
            rx * (1.0 - (1.0 - (distance / ry).powi(2)).max(0.0).sqrt())
        };
        let left = left + inset(self.radii[0], self.radii[2]);
        let right = right - inset(self.radii[1], self.radii[3]);
        (left, right)
    }
}

fn soft_bounds(border: &SoftBorder, source: &RetainedFrame) -> [f32; 4] {
    let [x, y] = border.origin;
    let [mut left, mut top, mut right, mut bottom] =
        [x, y, x + source.width as f32, y + source.height as f32];
    if let Some([l, t, r, b]) = border.clip {
        left = left.max(l);
        top = top.max(t);
        right = right.min(r);
        bottom = bottom.min(b);
    }
    [left, top, right, bottom]
}

fn edge_coverage(column: i64, row: i64, bounds: [f32; 4], clips: &[RoundedClip]) -> f32 {
    let [left, top, right, bottom] = bounds;
    let x = column as f32;
    let y = row as f32;
    let low = y.max(top);
    let high = (y + 1.0).min(bottom);
    let height = (high - low).max(0.0);
    let overlap = |lo: f32, hi: f32| ((x + 1.0).min(hi) - x.max(lo)).max(0.0);
    if clips.is_empty() {
        return height * overlap(left, right);
    }
    let sum: f32 = [0.125, 0.375, 0.625, 0.875].into_iter().map(|fraction| {
        let sample = low + height * fraction;
        let (lo, hi) = clips.iter().fold((left, right), |(lo, hi), clip| {
            let (start, end) = clip.span_at(sample);
            (lo.max(start), hi.min(end))
        });
        overlap(lo, hi)
    }).sum();
    height * sum * 0.25
}

fn clipped_span(layer: &CompositionLayer, row: i64, left: i64, right: i64) -> (i64, i64) {
    layer.rounded_clips.iter().fold((left, right), |(start, end), clip| {
        let (lo, hi) = clip.horizontal_span(row);
        (start.max(lo), end.min(hi))
    })
}

fn compose_sampled_layer(
    state: &X11State, gc: usize, source: &RetainedFrame, target: usize,
    layer: &CompositionLayer, [left, top, right, bottom]: [i64; 4],
) -> bool {
    let [x, y] = layer.offset.map(i64::from);
    let (width, height) = ((right - left) as u32, (bottom - top) as u32);
    let [sx, sy] = [left - x, top - y];
    let [dx, dy] = layer.sample_offset;
    let source_width = i64::from(source.width);
    let source_height = i64::from(source.height);
    let sample_x = (sx - i64::from(dx > 0.0)).clamp(0, source_width - 1);
    let sample_y = (sy - i64::from(dy > 0.0)).clamp(0, source_height - 1);
    let sample_width = (sx + i64::from(width) + i64::from(dx < 0.0)).clamp(sample_x + 1, source_width) - sample_x;
    let sample_height = (sy + i64::from(height) + i64::from(dy < 0.0)).clamp(sample_y + 1, source_height) - sample_y;
    let bounds = layer.soft_border.as_ref().map(|border| soft_bounds(border, source));
    unsafe {
        let src = (state.lib.XGetImage)(state.display, source.pixmap, sample_x as i32, sample_y as i32,
            sample_width as u32, sample_height as u32, usize::MAX, 2);
        if src.is_null() {
            return false;
        }
        let dst = (state.lib.XGetImage)(state.display, target, left as i32, top as i32,
            width, height, usize::MAX, 2);
        if dst.is_null() {
            (state.lib.XDestroyImage)(src);
            return false;
        }
        for row in top..bottom {
            let (start, end) = if bounds.is_some() { (left, right) } else { clipped_span(layer, row, left, right) };
            for column in start..end {
                let coverage = bounds.map_or(1.0, |bounds| edge_coverage(column, row, bounds, &layer.rounded_clips));
                if coverage <= 0.0 {
                    continue;
                }
                let (ix, iy) = ((column - left) as i32, (row - top) as i32);
                let src = if layer.sample_offset == [0.0; 2] {
                    let x = (column - x - sample_x).clamp(0, sample_width - 1) as i32;
                    let y = (row - y - sample_y).clamp(0, sample_height - 1) as i32;
                    (state.lib.XGetPixel)(src, x, y)
                } else {
                    let x = ((column - x - sample_x) as f32 - dx).clamp(0.0, (sample_width - 1) as f32);
                    let y = ((row - y - sample_y) as f32 - dy).clamp(0.0, (sample_height - 1) as f32);
                    let (x0, y0) = (x.floor() as i32, y.floor() as i32);
                    let (x1, y1) = ((x0 + 1).min(sample_width as i32 - 1), (y0 + 1).min(sample_height as i32 - 1));
                    let pixels = [
                        (state.lib.XGetPixel)(src, x0, y0), (state.lib.XGetPixel)(src, x1, y0),
                        (state.lib.XGetPixel)(src, x0, y1), (state.lib.XGetPixel)(src, x1, y1),
                    ];
                    interpolate_rgb(pixels, x.fract(), y.fract())
                };
                let dst_pixel = (state.lib.XGetPixel)(dst, ix, iy);
                let mut blended = dst_pixel & !0xff_ffff;
                for shift in [0, 8, 16] {
                    let src = (src >> shift) as u8;
                    let dst = (dst_pixel >> shift) as u8;
                    let channel = match layer.mode {
                        CompositionMode::Subtract => dst.saturating_sub(src),
                        CompositionMode::Invert => !src,
                        CompositionMode::SourceOver => src,
                    };
                    let channel = f32::from(dst) + (f32::from(channel) - f32::from(dst)) * coverage;
                    blended |= (channel.round() as usize) << shift;
                }
                (state.lib.XPutPixel)(dst, ix, iy, blended);
            }
        }
        (state.lib.XPutImage)(state.display, target, gc, dst, 0, 0, left as i32, top as i32, width, height);
        (state.lib.XDestroyImage)(dst);
        (state.lib.XDestroyImage)(src);
    }
    true
}

fn interpolate_rgb(pixels: [usize; 4], x: f32, y: f32) -> usize {
    let lerp = |left: f32, right: f32, amount| left + (right - left) * amount;
    [0, 8, 16].into_iter().fold(0, |color, shift| {
        let [tl, tr, bl, br] = pixels.map(|pixel| f32::from((pixel >> shift) as u8));
        let channel = lerp(lerp(tl, tr, x), lerp(bl, br, x), y).round() as usize;
        color | (channel << shift)
    })
}

pub fn compose_guest_frames(
    hwnd: usize,
    width: u32,
    height: u32,
    layers: &[CompositionLayer],
) -> bool {
    let Some(state) = state() else { return false };
    let mut windows = GUEST_WINDOWS.lock().unwrap();
    let Some(target) = windows.get(&hwnd).map(|window| window.host) else { return false };
    let count = u64::from(width) * u64::from(height);
    if count == 0 || count > 16_777_216 || width > 16384 || height > 16384 {
        return false;
    }
    let frames = layers.iter().map(|layer| {
        let frame = windows.get(&layer.source)?.frame.as_ref()?;
        Some((frame, layer))
    }).collect::<Option<Vec<_>>>();
    let Some(frames) = frames else { return false };
    let pixmap = unsafe {
        let depth = (state.lib.XDefaultDepth)(state.display, state.screen);
        (state.lib.XCreatePixmap)(state.display, target.xid, width, height, depth as u32)
    };
    if pixmap == 0 {
        return false;
    }
    let frame = RetainedFrame { pixmap, width, height };
    unsafe {
        let gc = (state.lib.XCreateGC)(state.display, pixmap, 0, std::ptr::null_mut());
        if gc == 0 {
            return false;
        }
        (state.lib.XFillRectangle)(state.display, pixmap, gc, 0, 0, width, height);
        for (source, layer) in frames {
            let [x, y] = layer.offset;
            let [clip_left, clip_top, clip_right, clip_bottom] =
                layer.clip.unwrap_or([0, 0, width as i32, height as i32]);
            let [left, top, right, bottom] = if let Some(border) = &layer.soft_border {
                let [left, top, right, bottom] = soft_bounds(border, source);
                [left.floor() as i64, top.floor() as i64, right.ceil() as i64, bottom.ceil() as i64]
            } else {
                [i64::from(x.max(clip_left)), i64::from(y.max(clip_top)),
                    (i64::from(x) + i64::from(source.width)).min(i64::from(clip_right)),
                    (i64::from(y) + i64::from(source.height)).min(i64::from(clip_bottom))]
            };
            let (left, top) = (left.max(0), top.max(0));
            let (right, bottom) = (right.min(i64::from(width)), bottom.min(i64::from(height)));
            if right <= left || bottom <= top {
                continue;
            }
            if layer.mode == CompositionMode::Subtract || layer.sample_offset != [0.0; 2] || layer.soft_border.is_some() {
                (state.lib.XSetFunction)(state.display, gc, 3); // GXcopy
                if !compose_sampled_layer(state, gc, source, pixmap, layer, [left, top, right, bottom]) {
                    (state.lib.XFreeGC)(state.display, gc);
                    return false;
                }
                continue;
            }
            let function = if layer.mode == CompositionMode::Invert { 12 } else { 3 }; // GXcopyInverted / GXcopy
            (state.lib.XSetFunction)(state.display, gc, function);
            if layer.rounded_clips.is_empty() {
                (state.lib.XCopyArea)(state.display, source.pixmap, pixmap, gc,
                    (left - i64::from(x)) as i32, (top - i64::from(y)) as i32,
                    (right - left) as u32, (bottom - top) as u32, left as i32, top as i32);
                continue;
            }
            for row in top..bottom {
                let (start, end) = clipped_span(layer, row, left, right);
                if start < end {
                    (state.lib.XCopyArea)(state.display, source.pixmap, pixmap, gc,
                        (start - i64::from(x)) as i32, (row - i64::from(y)) as i32,
                        (end - start) as u32, 1, start as i32, row as i32);
                }
            }
        }
        (state.lib.XFreeGC)(state.display, gc);
    }
    frame.blit(state, target);
    windows.get_mut(&hwnd).unwrap().frame = Some(frame);
    true
}


#[test]
fn foreground_grants_require_the_grantors_focus_and_target_process() {
    let grant = ForegroundGrant::read(&[71, 12, 34]).unwrap();
    assert!(grant.permits(71, 12));
    assert!(!grant.permits(71, 13));
    assert!(!grant.permits(70, 12));
    assert_eq!(grant.timestamp, 34);
    let any = ForegroundGrant::read(&[71, ASFW_ANY as usize, 34]).unwrap();
    assert!(any.permits(71, 13));
    assert!(!any.permits(70, 13));
    assert!(ForegroundGrant::read(&[71, 12]).is_none());
}
