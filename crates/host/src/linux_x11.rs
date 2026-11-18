//! Linux host display backend: X11 windows for guest HWND tokens.
//!
//! Mead loads `libX11.so.6` with `dlopen` at runtime (WSLg and every desktop
//! Linux provide it) and opens one display for the process. Guest top-level
//! windows get real X11 windows so a GPU backend (Vulkan/Mesa) can present
//! to them.

use std::sync::OnceLock;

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
    XOpenDisplay: unsafe extern "C" fn(name: *const u8) -> usize,
    #[allow(dead_code)] // kept for the shutdown path
    XCloseDisplay: unsafe extern "C" fn(display: usize) -> i32,
    XDefaultScreen: unsafe extern "C" fn(display: usize) -> i32,
    XRootWindow: unsafe extern "C" fn(display: usize, screen: i32) -> usize,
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
    XMapWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
    XFlush: unsafe extern "C" fn(display: usize) -> i32,
    XSync: unsafe extern "C" fn(display: usize, discard: i32) -> i32,
    XDestroyWindow: unsafe extern "C" fn(display: usize, window: usize) -> i32,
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
        XOpenDisplay: transmute_symbol(&library, "XOpenDisplay")?,
        XCloseDisplay: transmute_symbol(&library, "XCloseDisplay")?,
        XDefaultScreen: transmute_symbol(&library, "XDefaultScreen")?,
        XRootWindow: transmute_symbol(&library, "XRootWindow")?,
        XCreateSimpleWindow: transmute_symbol(&library, "XCreateSimpleWindow")?,
        XStoreName: transmute_symbol(&library, "XStoreName")?,
        XMapWindow: transmute_symbol(&library, "XMapWindow")?,
        XFlush: transmute_symbol(&library, "XFlush")?,
        XSync: transmute_symbol(&library, "XSync")?,
        XDestroyWindow: transmute_symbol(&library, "XDestroyWindow")?,
    })
}

/// Process-wide state: entry points plus the open display.
struct X11State {
    lib: Xlib,
    display: usize,
    root: usize,
}

static STATE: OnceLock<Option<X11State>> = OnceLock::new();

fn state() -> Option<&'static X11State> {
    STATE
        .get_or_init(|| {
            let lib = resolve()?;
            let display = unsafe { (lib.XOpenDisplay)(std::ptr::null()) };
            if display == 0 {
                return None;
            }
            let screen = unsafe { (lib.XDefaultScreen)(display) };
            let root = unsafe { (lib.XRootWindow)(display, screen) };
            Some(X11State { lib, display, root })
        })
        .as_ref()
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
pub fn create_window(title: &str, width: u32, height: u32) -> Option<HostWindow> {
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
    unsafe { (state.lib.XMapWindow)(state.display, xid) };
    unsafe { (state.lib.XFlush)(state.display) };
    Some(HostWindow { xid })
}

/// Update a window's title.
pub fn set_title(window: HostWindow, title: &str) {
    let Some(state) = state() else { return };
    let mut title_bytes = title.as_bytes().to_vec();
    title_bytes.push(0);
    unsafe { (state.lib.XStoreName)(state.display, window.xid, title_bytes.as_ptr()) };
    unsafe { (state.lib.XFlush)(state.display) };
}

/// Flush pending X requests without blocking (keeps the window alive while
/// the guest spins its message loop).
pub fn pump() {
    let Some(state) = state() else { return };
    unsafe { (state.lib.XFlush)(state.display) };
}

/// Destroy a host window.
pub fn destroy_window(window: HostWindow) {
    let Some(state) = state() else { return };
    unsafe { (state.lib.XDestroyWindow)(state.display, window.xid) };
    unsafe { (state.lib.XFlush)(state.display) };
}

/// Flush and block until the X server has processed everything.
pub fn sync() {
    let Some(state) = state() else { return };
    unsafe { (state.lib.XSync)(state.display, 0) };
}

/// The display pointer for GPU backends (Vulkan xlib surface).
pub fn display_pointer() -> Option<usize> {
    state().map(|state| state.display)
}

/// Guest HWND token → host X11 window registry.
static GUEST_WINDOWS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<usize, HostWindow>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// Register a host window for a guest HWND token.
///
/// Called by the USER32 surface when the guest creates a top-level window.
pub fn register_guest_window(hwnd: usize, host_window: HostWindow) {
    GUEST_WINDOWS.lock().unwrap().insert(hwnd, host_window);
}

/// The X11 window id backing a guest HWND token, or `None`.
pub fn window_xid(hwnd: usize) -> Option<usize> {
    GUEST_WINDOWS
        .lock()
        .unwrap()
        .get(&hwnd)
        .map(|window| window.xid)
}

/// Forget a guest HWND token (window destroyed).
pub fn unregister_guest_window(hwnd: usize) {
    if let Some(host_window) = GUEST_WINDOWS.lock().unwrap().remove(&hwnd) {
        destroy_window(host_window);
    }
}
