//! Win32 OpenGL on the host X11 display. Guest entry points use the Win64 ABI.

use mead_host::linux_x11::{self, HostLibrary};
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::sync::{LazyLock, Mutex, OnceLock};

const GLX_VISUAL_ID: i32 = 0x800b;
const RGBA_DOUBLE_BUFFERED: i32 = 1;

struct Glx {
    display: usize,
    config: usize,
    create_attribs: bool,
    swap_control: Option<SwapControl>,
    library: &'static HostLibrary,
}

#[derive(Clone, Copy)]
enum SwapControl {
    Ext,
    Mesa,
}

static LIBRARY: LazyLock<Option<HostLibrary>> = LazyLock::new(|| HostLibrary::load("libGL.so.1"));
static GLX: OnceLock<Option<Glx>> = OnceLock::new();

#[derive(Default)]
struct Objects {
    formats: HashMap<usize, i32>,
    contexts: HashMap<usize, usize>,
    next: usize,
}

static OBJECTS: LazyLock<Mutex<Objects>> = LazyLock::new(|| Mutex::new(Objects::default()));

thread_local! {
    static CURRENT: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

macro_rules! symbol {
    ($library:expr, $name:literal, $type:ty) => {{
        $library
            .symbol($name)
            .map(|address| unsafe { std::mem::transmute::<usize, $type>(address) })
    }};
}

pub(crate) fn available() -> bool {
    LIBRARY.is_some()
}

fn glx() -> Option<&'static Glx> {
    GLX.get_or_init(|| {
        let library = LIBRARY.as_ref()?;
        let display = linux_x11::display_pointer()?;
        let (screen, visual) = linux_x11::default_visual_id()?;
        let choose = symbol!(
            library,
            "glXChooseFBConfig",
            unsafe extern "C" fn(usize, i32, *const i32, *mut i32) -> *mut usize
        )?;
        let get = symbol!(
            library,
            "glXGetFBConfigAttrib",
            unsafe extern "C" fn(usize, usize, i32, *mut i32) -> i32
        )?;
        let attrs = [0x8010, 1, 0x8011, 1, 5, 1, 8, 8, 9, 8, 10, 8, 0];
        let mut len = 0;
        let choices = unsafe { choose(display, screen, attrs.as_ptr(), &mut len) };
        if choices.is_null() {
            return None;
        }
        let configs = unsafe { std::slice::from_raw_parts(choices, len.max(0) as usize) };
        let config = configs.iter().copied().find(|&config| {
            let mut id = 0;
            unsafe { get(display, config, GLX_VISUAL_ID, &mut id) == 0 && id as usize == visual }
        });
        unsafe { linux_x11::free_xlib(choices.cast()) };
        let query_extensions = symbol!(
            library,
            "glXQueryExtensionsString",
            unsafe extern "C" fn(usize, i32) -> *const i8
        )?;
        let extensions = unsafe { query_extensions(display, screen) };
        let supports = |extension: &[u8]| {
            !extensions.is_null()
                && unsafe { CStr::from_ptr(extensions) }
                    .to_bytes()
                    .split(|&byte| byte == b' ')
                    .any(|name| name == extension)
        };
        let swap_control = if supports(b"GLX_EXT_swap_control") {
            Some(SwapControl::Ext)
        } else if supports(b"GLX_MESA_swap_control") {
            Some(SwapControl::Mesa)
        } else {
            None
        };
        Some(Glx {
            display,
            config: config?,
            create_attribs: supports(b"GLX_ARB_create_context"),
            swap_control,
            library,
        })
    })
    .as_ref()
}

fn drawable(dc: usize) -> Option<(usize, usize)> {
    let window = crate::user32::dc_window(dc)?;
    Some((window, linux_x11::window_xid(window)?))
}

pub(crate) fn forget_window(window: usize) {
    OBJECTS.lock().unwrap().formats.remove(&window);
}

pub unsafe extern "win64" fn choose_pixel_format(dc: usize, pfd: *const u8) -> i32 {
    if pfd.is_null() || drawable(dc).is_none() || glx().is_none() {
        return 0;
    }
    RGBA_DOUBLE_BUFFERED
}

pub unsafe extern "win64" fn describe_pixel_format(
    dc: usize,
    index: i32,
    size: u32,
    pfd: *mut u8,
) -> i32 {
    if drawable(dc).is_none() || glx().is_none() {
        return 0;
    }
    if pfd.is_null() {
        return RGBA_DOUBLE_BUFFERED;
    }
    if index != RGBA_DOUBLE_BUFFERED || size < 40 {
        return 0;
    }
    let gl = glx().unwrap();
    let Some(get) = symbol!(
        gl.library,
        "glXGetFBConfigAttrib",
        unsafe extern "C" fn(usize, usize, i32, *mut i32) -> i32
    ) else {
        return 0;
    };
    let attribute = |name| {
        let mut value = 0;
        unsafe { get(gl.display, gl.config, name, &mut value) };
        value as u8
    };
    let (red, green, blue, alpha) = (attribute(8), attribute(9), attribute(10), attribute(11));
    unsafe {
        pfd.write_bytes(0, 40);
        pfd.cast::<u16>().write_unaligned(40);
        pfd.add(2).cast::<u16>().write_unaligned(1);
        pfd.add(4).cast::<u32>().write_unaligned(0x25); // Window, double buffer, OpenGL.
        pfd.add(9).write(red + green + blue);
        pfd.add(10).write(red);
        pfd.add(11).write(blue + green);
        pfd.add(12).write(green);
        pfd.add(13).write(blue);
        pfd.add(14).write(blue);
        pfd.add(16).write(alpha);
        pfd.add(23).write(attribute(12));
        pfd.add(24).write(attribute(13));
    }
    RGBA_DOUBLE_BUFFERED
}

pub extern "win64" fn get_pixel_format(dc: usize) -> i32 {
    let Some((window, _)) = drawable(dc) else {
        return 0;
    };
    OBJECTS
        .lock()
        .unwrap()
        .formats
        .get(&window)
        .copied()
        .unwrap_or(0)
}

pub extern "win64" fn set_pixel_format(dc: usize, format: i32, _descriptor: *const u8) -> i32 {
    let Some((window, _)) = drawable(dc) else {
        return 0;
    };
    if format != RGBA_DOUBLE_BUFFERED || glx().is_none() {
        return 0;
    }
    let mut objects = OBJECTS.lock().unwrap();
    if objects.formats.contains_key(&window) {
        return 0;
    }
    objects.formats.insert(window, format);
    1
}

fn create_context(dc: usize, share: usize, attrs: *const i32) -> Option<usize> {
    if get_pixel_format(dc) == 0 {
        return None;
    }
    let gl = glx()?;
    let mut objects = OBJECTS.lock().unwrap();
    let shared = if share == 0 {
        0
    } else {
        *objects.contexts.get(&share)?
    };
    let context = if attrs.is_null() {
        let create = symbol!(
            gl.library,
            "glXCreateNewContext",
            unsafe extern "C" fn(usize, usize, i32, usize, i32) -> usize
        )?;
        unsafe { create(gl.display, gl.config, 0x8014, shared, 1) }
    } else {
        let create = gl_proc("glXCreateContextAttribsARB")?;
        let create: unsafe extern "C" fn(usize, usize, usize, i32, *const i32) -> usize =
            unsafe { std::mem::transmute(create) };
        unsafe { create(gl.display, gl.config, shared, 1, attrs) }
    };
    if context == 0 {
        return None;
    }
    objects.next += 1;
    let token = objects.next;
    objects.contexts.insert(token, context);
    Some(token)
}

extern "win64" fn wglCreateContext(dc: usize) -> usize {
    let result = create_context(dc, 0, std::ptr::null()).unwrap_or(0);
    mead_rt::log!(format_args!("wglCreateContext(dc={dc:#x}) -> {result:#x}"));
    result
}

extern "win64" fn wglCreateContextAttribsARB(dc: usize, share: usize, attrs: *const i32) -> usize {
    create_context(dc, share, attrs).unwrap_or(0)
}

extern "win64" fn wglDeleteContext(context: usize) -> i32 {
    let Some(gl) = glx() else { return 0 };
    let Some(destroy) = symbol!(
        gl.library,
        "glXDestroyContext",
        unsafe extern "C" fn(usize, usize)
    ) else {
        return 0;
    };
    if CURRENT.get().0 == context && wglMakeCurrent(0, 0) == 0 {
        return 0;
    }
    let Some(host) = OBJECTS.lock().unwrap().contexts.remove(&context) else {
        return 0;
    };
    unsafe { destroy(gl.display, host) };
    1
}

extern "win64" fn wglMakeCurrent(dc: usize, context: usize) -> i32 {
    let Some(gl) = glx() else { return 0 };
    let mut objects = None;
    let (xid, host) = if context == 0 {
        (0, 0)
    } else {
        if get_pixel_format(dc) == 0 {
            return 0;
        }
        let Some((_, xid)) = drawable(dc) else {
            return 0;
        };
        let table = objects.insert(OBJECTS.lock().unwrap());
        let Some(host) = table.contexts.get(&context).copied() else {
            return 0;
        };
        (xid, host)
    };
    let Some(make_current) = symbol!(
        gl.library,
        "glXMakeCurrent",
        unsafe extern "C" fn(usize, usize, usize) -> i32
    ) else {
        return 0;
    };
    if unsafe { make_current(gl.display, xid, host) } == 0 {
        return 0;
    }
    mead_rt::log!(format_args!(
        "wglMakeCurrent(dc={dc:#x}, context={context:#x})"
    ));
    CURRENT.set(if context == 0 { (0, 0) } else { (context, dc) });
    1
}

extern "win64" fn wglGetCurrentContext() -> usize {
    CURRENT.get().0
}
extern "win64" fn wglGetCurrentDC() -> usize {
    CURRENT.get().1
}

extern "win64" fn wglShareLists(_source: usize, _dest: usize) -> i32 {
    // GLX establishes sharing at context creation.
    0
}

pub extern "win64" fn swap_buffers(dc: usize) -> i32 {
    let Some(gl) = glx() else { return 0 };
    let Some((_, xid)) = drawable(dc) else {
        return 0;
    };
    if get_pixel_format(dc) == 0 {
        return 0;
    }
    let Some(swap) = symbol!(
        gl.library,
        "glXSwapBuffers",
        unsafe extern "C" fn(usize, usize)
    ) else {
        return 0;
    };
    unsafe { swap(gl.display, xid) };
    1
}

fn gl_proc(name: &str) -> Option<usize> {
    let library = LIBRARY.as_ref()?;
    if let Some(address) = library.symbol(name) {
        return Some(address);
    }
    let get = symbol!(
        library,
        "glXGetProcAddressARB",
        unsafe extern "C" fn(*const u8) -> usize
    )?;
    let name = std::ffi::CString::new(name).ok()?;
    let address = unsafe { get(name.as_ptr().cast()) };
    (address != 0).then_some(address)
}

extern "win64" fn wglGetExtensionsStringARB(_dc: usize) -> *const i8 {
    match glx().map(|gl| (gl.create_attribs, gl.swap_control.is_some())) {
        Some((true, true)) => {
            c"WGL_ARB_create_context WGL_ARB_create_context_profile WGL_EXT_swap_control".as_ptr()
        }
        Some((true, false)) => c"WGL_ARB_create_context WGL_ARB_create_context_profile".as_ptr(),
        Some((false, true)) => c"WGL_EXT_swap_control".as_ptr(),
        _ => c"".as_ptr(),
    }
}

extern "win64" fn wglSwapIntervalEXT(interval: i32) -> i32 {
    let Some(gl) = glx() else { return 0 };
    let Some((_, xid)) = drawable(CURRENT.get().1) else {
        return 0;
    };
    if interval < 0 {
        return 0;
    }
    match gl.swap_control {
        Some(SwapControl::Ext) => {
            let Some(address) = gl_proc("glXSwapIntervalEXT") else {
                return 0;
            };
            let native: unsafe extern "C" fn(usize, usize, i32) =
                unsafe { std::mem::transmute(address) };
            unsafe { native(gl.display, xid, interval) };
            1
        }
        Some(SwapControl::Mesa) => {
            let Some(address) = gl_proc("glXSwapIntervalMESA") else {
                return 0;
            };
            let native: unsafe extern "C" fn(u32) -> i32 = unsafe { std::mem::transmute(address) };
            i32::from(unsafe { native(interval as u32) } == 0)
        }
        None => 0,
    }
}

extern "win64" fn wglGetSwapIntervalEXT() -> i32 {
    let Some(gl) = glx() else { return 0 };
    let Some((_, xid)) = drawable(CURRENT.get().1) else {
        return 0;
    };
    match gl.swap_control {
        Some(SwapControl::Ext) => {
            let Some(query) = symbol!(
                gl.library,
                "glXQueryDrawable",
                unsafe extern "C" fn(usize, usize, i32, *mut u32)
            ) else {
                return 0;
            };
            let mut interval = 0;
            unsafe { query(gl.display, xid, 0x20f1, &mut interval) }; // GLX_SWAP_INTERVAL_EXT
            interval as i32
        }
        Some(SwapControl::Mesa) => {
            let Some(address) = gl_proc("glXGetSwapIntervalMESA") else {
                return 0;
            };
            let native: unsafe extern "C" fn() -> i32 = unsafe { std::mem::transmute(address) };
            unsafe { native() }
        }
        None => 0,
    }
}

unsafe extern "win64" fn wglGetProcAddress(name: *const i8) -> usize {
    if CURRENT.get().0 == 0 || name.is_null() {
        return 0;
    }
    let Ok(name) = unsafe { CStr::from_ptr(name) }.to_str() else {
        return 0;
    };
    let Some(gl) = glx() else { return 0 };
    match name {
        "wglCreateContextAttribsARB" if gl.create_attribs => fn_addr!(wglCreateContextAttribsARB),
        "wglGetExtensionsStringARB" => fn_addr!(wglGetExtensionsStringARB),
        "wglSwapIntervalEXT" if gl.swap_control.is_some() => fn_addr!(wglSwapIntervalEXT),
        "wglGetSwapIntervalEXT" if gl.swap_control.is_some() => fn_addr!(wglGetSwapIntervalEXT),
        _ => resolve_gl(name).unwrap_or(0),
    }
}

pub(crate) fn resolve(name: &str) -> Option<usize> {
    Some(match name {
        "wglCreateContext" => fn_addr!(wglCreateContext),
        "wglDeleteContext" => fn_addr!(wglDeleteContext),
        "wglMakeCurrent" => fn_addr!(wglMakeCurrent),
        "wglGetCurrentContext" => fn_addr!(wglGetCurrentContext),
        "wglGetCurrentDC" => fn_addr!(wglGetCurrentDC),
        "wglGetProcAddress" => fn_addr!(wglGetProcAddress),
        "wglShareLists" => fn_addr!(wglShareLists),
        _ => return resolve_gl(name),
    })
}

macro_rules! gl_functions {
    ($(fn $name:ident($($arg:ident: $kind:ty),*) $(-> $ret:ty)?;)+) => {
        $(
            unsafe extern "win64" fn $name($($arg: $kind),*) $(-> $ret)? {
                type Native = unsafe extern "C" fn($($kind),*) $(-> $ret)?;
                static ADDRESS: OnceLock<usize> = OnceLock::new();
                let address = *ADDRESS.get_or_init(|| gl_proc(stringify!($name)).unwrap_or(0));
                // resolve_gl verifies that this host entry point exists.
                let native: Native = unsafe { std::mem::transmute(address) };
                unsafe { native($($arg),*) }
            }
        )+
        fn resolve_gl(name: &str) -> Option<usize> {
            let bridge = match name {
                $(stringify!($name) => fn_addr!($name),)+
                _ => return None,
            };
            gl_proc(name)?;
            Some(bridge)
        }
    };
}

include!("opengl/functions.rs");
