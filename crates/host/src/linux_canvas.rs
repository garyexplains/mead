//! CPU drawing into an XRGB8888 buffer. Cairo supplies font rasterization.

use super::linux_x11::HostLibrary;
use std::ffi::{c_void, CString};
use std::path::PathBuf;
use std::sync::OnceLock;

type Handle = *mut c_void;
type Unary = unsafe extern "C" fn(Handle);

fn app_font_directory() -> Option<&'static PathBuf> {
    static DIRECTORY: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIRECTORY
        .get_or_init(|| {
            std::env::var_os("MEAD_CONFIG_DIR")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".mead")))
                .and_then(|dir| std::path::absolute(dir.join("fonts")).ok())
        })
        .as_ref()
}

fn register_app_fonts() -> Option<()> {
    let fonts = app_font_directory()?;
    if !fonts.is_dir() {
        return None;
    }
    let path = CString::new(fonts.as_os_str().as_encoded_bytes()).ok()?;
    let library = HostLibrary::load("libfontconfig.so.1")?;
    let add_dir: unsafe extern "C" fn(Handle, *const u8) -> i32 =
        unsafe { std::mem::transmute(library.symbol("FcConfigAppFontAddDir")?) };
    // A null FcConfig selects Fontconfig's current configuration in this process.
    unsafe { add_dir(std::ptr::null_mut(), path.as_ptr().cast()) };
    Some(())
}

struct BitmapFonts {
    create_pattern: unsafe extern "C" fn() -> Handle,
    destroy_pattern: Unary,
    add_string: unsafe extern "C" fn(Handle, *const u8, *const u8) -> i32,
    add_integer: unsafe extern "C" fn(Handle, *const u8, i32) -> i32,
    add_bool: unsafe extern "C" fn(Handle, *const u8, i32) -> i32,
    create_face: unsafe extern "C" fn(Handle) -> Handle,
}

impl BitmapFonts {
    fn load() -> Option<Self> {
        let fc = HostLibrary::load("libfontconfig.so.1")?;
        let cairo = HostLibrary::load("libcairo.so.2")?;
        unsafe {
            Some(Self {
                create_pattern: std::mem::transmute(fc.symbol("FcPatternCreate")?),
                destroy_pattern: std::mem::transmute(fc.symbol("FcPatternDestroy")?),
                add_string: std::mem::transmute(fc.symbol("FcPatternAddString")?),
                add_integer: std::mem::transmute(fc.symbol("FcPatternAddInteger")?),
                add_bool: std::mem::transmute(fc.symbol("FcPatternAddBool")?),
                create_face: std::mem::transmute(
                    cairo.symbol("cairo_ft_font_face_create_for_pattern")?,
                ),
            })
        }
    }

    fn face(family: &str) -> Option<Handle> {
        let filename = match family.to_ascii_lowercase().as_str() {
            "courier" => "courier.ttf",
            "fixedsys" => "fixedsys.ttf",
            "ms sans serif" => "ms_sans_serif.ttf",
            "small fonts" => "small_fonts.ttf",
            "system" => "system.ttf",
            _ => return None,
        };
        let font = app_font_directory()?.join(filename);
        if !font.is_file() {
            return None;
        }
        let path = CString::new(font.as_os_str().as_encoded_bytes()).ok()?;
        static BITMAP_FONTS: OnceLock<Option<BitmapFonts>> = OnceLock::new();
        let api = BITMAP_FONTS.get_or_init(Self::load).as_ref()?;
        // Host Fontconfig rules can reject bitmap-only fonts from family matches.
        unsafe {
            let pattern = (api.create_pattern)();
            if pattern.is_null() {
                return None;
            }
            let face = ((api.add_string)(pattern, c"file".as_ptr().cast(), path.as_ptr().cast())
                != 0
                && (api.add_integer)(pattern, c"index".as_ptr().cast(), 0) != 0
                && (api.add_bool)(pattern, c"scalable".as_ptr().cast(), 0) != 0
                && (api.add_bool)(pattern, c"embeddedbitmap".as_ptr().cast(), 1) != 0)
                .then(|| (api.create_face)(pattern));
            (api.destroy_pattern)(pattern);
            face
        }
    }
}

macro_rules! cairo {
    ($($name:ident: $ty:ty),+ $(,)?) => {
        struct Cairo { $($name: $ty),+ }

        impl Cairo {
            fn load() -> Option<Self> {
                let library = HostLibrary::load("libcairo.so.2")?;
                Some(Self {
                    $($name: unsafe {
                        std::mem::transmute::<usize, $ty>(
                            library.symbol(concat!("cairo_", stringify!($name)))?,
                        )
                    }),+
                })
            }
        }
    };
}

#[repr(C)]
#[derive(Default)]
struct TextExtents {
    x_bearing: f64,
    y_bearing: f64,
    width: f64,
    height: f64,
    x_advance: f64,
    y_advance: f64,
}

#[repr(C)]
#[derive(Default)]
struct FontExtents {
    ascent: f64,
    descent: f64,
    height: f64,
    max_x_advance: f64,
    max_y_advance: f64,
}

cairo! {
    image_surface_create_for_data: unsafe extern "C" fn(*mut u8, i32, i32, i32, i32) -> Handle,
    surface_status: unsafe extern "C" fn(Handle) -> i32,
    surface_destroy: Unary,
    surface_flush: Unary,
    create: unsafe extern "C" fn(Handle) -> Handle,
    destroy: Unary,
    set_source_rgba: unsafe extern "C" fn(Handle, f64, f64, f64, f64),
    set_source_rgb: unsafe extern "C" fn(Handle, f64, f64, f64),
    rectangle: unsafe extern "C" fn(Handle, f64, f64, f64, f64),
    fill: Unary,
    save: Unary,
    restore: Unary,
    clip: Unary,
    translate: unsafe extern "C" fn(Handle, f64, f64),
    move_to: unsafe extern "C" fn(Handle, f64, f64),
    line_to: unsafe extern "C" fn(Handle, f64, f64),
    set_line_width: unsafe extern "C" fn(Handle, f64),
    stroke: unsafe extern "C" fn(Handle),
    select_font_face: unsafe extern "C" fn(Handle, *const u8, i32, i32),
    set_font_face: unsafe extern "C" fn(Handle, Handle),
    font_face_status: unsafe extern "C" fn(Handle) -> i32,
    font_face_destroy: Unary,
    set_font_size: unsafe extern "C" fn(Handle, f64),
    font_extents: unsafe extern "C" fn(Handle, *mut FontExtents),
    text_extents: unsafe extern "C" fn(Handle, *const u8, *mut TextExtents),
    show_text: unsafe extern "C" fn(Handle, *const u8),
}

/// A drawing context that borrows its pixel storage for the duration of a frame.
pub struct Canvas<'a> {
    cairo: &'static Cairo,
    surface: Handle,
    context: Handle,
    _pixels: &'a mut [u32],
}

impl<'a> Canvas<'a> {
    pub fn new(pixels: &'a mut [u32], width: u32, height: u32) -> Option<Self> {
        static CAIRO: OnceLock<Option<Cairo>> = OnceLock::new();
        let cairo = CAIRO
            .get_or_init(|| {
                let cairo = Cairo::load()?;
                register_app_fonts();
                Some(cairo)
            })
            .as_ref()?;
        let stride = i32::try_from(width.checked_mul(4)?).ok()?;
        let w = i32::try_from(width).ok()?;
        let h = i32::try_from(height).ok()?;
        if width == 0 || height == 0 || pixels.len() != width as usize * height as usize {
            return None;
        }

        unsafe {
            const FORMAT_RGB24: i32 = 1; // XRGB8888 in native byte order.
            let surface = (cairo.image_surface_create_for_data)(
                pixels.as_mut_ptr().cast(),
                FORMAT_RGB24,
                w,
                h,
                stride,
            );
            if (cairo.surface_status)(surface) != 0 {
                (cairo.surface_destroy)(surface);
                return None;
            }
            let context = (cairo.create)(surface);
            (cairo.select_font_face)(context, c"Tahoma".as_ptr().cast(), 0, 0);
            (cairo.set_font_size)(context, 14.0);
            Some(Self {
                cairo,
                surface,
                context,
                _pixels: pixels,
            })
        }
    }

    fn color(&self, rgb: u32) {
        let channel = |shift: u32| f64::from((rgb >> shift) & 255) / 255.0;
        unsafe { (self.cairo.set_source_rgb)(self.context, channel(16), channel(8), channel(0)) };
    }

    fn path(&self, [left, top, right, bottom]: [i32; 4]) {
        unsafe {
            (self.cairo.rectangle)(
                self.context,
                f64::from(left),
                f64::from(top),
                (f64::from(right) - f64::from(left)).max(0.0),
                (f64::from(bottom) - f64::from(top)).max(0.0),
            );
        }
    }

    pub fn fill(&self, bounds: [i32; 4], rgb: u32) {
        self.color(rgb);
        self.path(bounds);
        unsafe { (self.cairo.fill)(self.context) };
    }

    pub fn fill_argb(&self, bounds: [i32; 4], argb: u32) {
        let channel = |shift: u32| f64::from((argb >> shift) & 255) / 255.0;
        unsafe {
            (self.cairo.set_source_rgba)(self.context, channel(16), channel(8), channel(0), channel(24));
        }
        self.path(bounds);
        unsafe { (self.cairo.fill)(self.context) };
    }

    pub fn translate(&self, x: i32, y: i32) {
        unsafe { (self.cairo.translate)(self.context, f64::from(x), f64::from(y)) };
    }

    pub fn line(&self, start: [i32; 2], end: [i32; 2], width: i32, rgb: u32) {
        self.color(rgb);
        unsafe {
            (self.cairo.set_line_width)(self.context, f64::from(width.max(1)));
            (self.cairo.move_to)(
                self.context,
                f64::from(start[0]) + 0.5,
                f64::from(start[1]) + 0.5,
            );
            (self.cairo.line_to)(
                self.context,
                f64::from(end[0]) + 0.5,
                f64::from(end[1]) + 0.5,
            );
            (self.cairo.stroke)(self.context);
        }
    }

    pub fn save(&self) {
        unsafe { (self.cairo.save)(self.context) };
    }

    pub fn restore(&self) {
        unsafe { (self.cairo.restore)(self.context) };
    }

    pub fn clip(&self, bounds: [i32; 4]) {
        self.path(bounds);
        unsafe { (self.cairo.clip)(self.context) };
    }

    pub fn clip_rectangles(&self, rectangles: &[[i32; 4]]) {
        for &rectangle in rectangles {
            self.path(rectangle);
        }
        unsafe { (self.cairo.clip)(self.context) };
    }

    pub fn set_font(&self, family: &str, size: i32, bold: bool, italic: bool) {
        if !bold && !italic {
            if let Some(face) = BitmapFonts::face(family) {
                unsafe {
                    let status = (self.cairo.font_face_status)(face);
                    if status == 0 {
                        (self.cairo.set_font_face)(self.context, face);
                    }
                    (self.cairo.font_face_destroy)(face);
                    if status == 0 {
                        (self.cairo.set_font_size)(self.context, f64::from(size));
                        return;
                    }
                }
            }
        }
        let family = CString::new(family).ok();
        let family = family.as_deref().unwrap_or(c"sans-serif");
        unsafe {
            (self.cairo.select_font_face)(
                self.context,
                family.as_ptr().cast(),
                i32::from(italic),
                i32::from(bold),
            );
            (self.cairo.set_font_size)(self.context, f64::from(size));
        }
    }

    fn font_extents(&self) -> FontExtents {
        let mut extents = FontExtents::default();
        unsafe { (self.cairo.font_extents)(self.context, &mut extents) };
        extents
    }

    pub fn ascent(&self) -> i32 {
        self.font_extents().ascent.ceil() as i32
    }

    pub fn line_height(&self) -> i32 {
        let extents = self.font_extents();
        extents.height.max(extents.ascent + extents.descent).ceil() as i32
    }

    /// Draw at the top-left of the font's line box.
    pub fn text_at(&self, x: i32, y: i32, text: &str, rgb: u32) {
        let Ok(text) = CString::new(text) else { return };
        let baseline = f64::from(y) + self.font_extents().ascent;
        self.color(rgb);
        unsafe {
            (self.cairo.move_to)(self.context, f64::from(x), baseline);
            (self.cairo.show_text)(self.context, text.as_ptr().cast());
        }
    }

    pub fn text_width(&self, text: &str) -> i32 {
        let Ok(text) = CString::new(text) else {
            return 0;
        };
        let mut extents = TextExtents::default();
        unsafe { (self.cairo.text_extents)(self.context, text.as_ptr().cast(), &mut extents) };
        extents.x_advance.ceil() as i32
    }

    /// Draw a vertically centered line. Alignment is left, center, or right.
    pub fn text(&self, bounds: [i32; 4], text: &str, alignment: std::cmp::Ordering, rgb: u32) {
        let Ok(text) = CString::new(text) else { return };
        let [left, top, right, bottom] = bounds.map(f64::from);
        let mut extents = TextExtents::default();
        unsafe {
            (self.cairo.text_extents)(self.context, text.as_ptr().cast(), &mut extents);
            let x = match alignment {
                std::cmp::Ordering::Less => left,
                std::cmp::Ordering::Equal => (left + right - extents.x_advance) / 2.0,
                std::cmp::Ordering::Greater => right - extents.x_advance,
            };
            let y = (top + bottom - extents.height) / 2.0 - extents.y_bearing;
            (self.cairo.save)(self.context);
            self.path(bounds);
            (self.cairo.clip)(self.context);
            self.color(rgb);
            (self.cairo.move_to)(self.context, x, y);
            (self.cairo.show_text)(self.context, text.as_ptr().cast());
            (self.cairo.restore)(self.context);
        }
    }
}

impl Drop for Canvas<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.cairo.destroy)(self.context);
            (self.cairo.surface_flush)(self.surface);
            (self.cairo.surface_destroy)(self.surface);
        }
    }
}

/// Fontconfig metadata for one installed SFNT font.
pub struct InstalledFont {
    pub family: String,
    pub full_name: String,
    pub style: String,
    pub bold: bool,
    pub italic: bool,
}

pub fn installed_font(path: &std::path::Path) -> Option<InstalledFont> {
    type Query = unsafe extern "C" fn(*const u8, u32, Handle, *mut i32) -> Handle;
    type GetString = unsafe extern "C" fn(Handle, *const u8, i32, *mut *const u8) -> i32;
    type GetInteger = unsafe extern "C" fn(Handle, *const u8, i32, *mut i32) -> i32;

    let library = HostLibrary::load("libfontconfig.so.1")?;
    let query: Query = unsafe { std::mem::transmute(library.symbol("FcFreeTypeQuery")?) };
    let get_string: GetString = unsafe { std::mem::transmute(library.symbol("FcPatternGetString")?) };
    let get_integer: GetInteger = unsafe { std::mem::transmute(library.symbol("FcPatternGetInteger")?) };
    let destroy: Unary = unsafe { std::mem::transmute(library.symbol("FcPatternDestroy")?) };
    let path = CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut count = 0;
    let pattern = unsafe { query(path.as_ptr().cast(), 0, std::ptr::null_mut(), &mut count) };
    if pattern.is_null() {
        return None;
    }
    let string = |name: &std::ffi::CStr| {
        let mut value = std::ptr::null();
        (unsafe { get_string(pattern, name.as_ptr().cast(), 0, &mut value) } == 0)
            .then(|| unsafe { std::ffi::CStr::from_ptr(value.cast()) }.to_string_lossy().into_owned())
    };
    let int = |name: &std::ffi::CStr, default: i32| {
        let mut value = default;
        unsafe { get_integer(pattern, name.as_ptr().cast(), 0, &mut value) };
        value
    };
    let font = string(c"family").map(|family| InstalledFont {
        full_name: string(c"fullname").unwrap_or_else(|| family.clone()),
        family,
        style: string(c"style").unwrap_or_else(|| "Regular".into()),
        bold: int(c"weight", 80) >= 180,
        italic: int(c"slant", 0) != 0,
    });
    unsafe { destroy(pattern) };
    font
}

/// Select the host's configured sans-serif font file.
pub fn sans_serif_font_file() -> Option<PathBuf> {
    type Parse = unsafe extern "C" fn(*const u8) -> Handle;
    type Substitute = unsafe extern "C" fn(Handle, Handle, i32) -> i32;
    type Match = unsafe extern "C" fn(Handle, Handle, *mut i32) -> Handle;
    type GetString = unsafe extern "C" fn(Handle, *const u8, i32, *mut *const u8) -> i32;

    let library = HostLibrary::load("libfontconfig.so.1")?;
    let parse: Parse = unsafe { std::mem::transmute(library.symbol("FcNameParse")?) };
    let substitute: Substitute = unsafe { std::mem::transmute(library.symbol("FcConfigSubstitute")?) };
    let defaults: Unary = unsafe { std::mem::transmute(library.symbol("FcDefaultSubstitute")?) };
    let select: Match = unsafe { std::mem::transmute(library.symbol("FcFontMatch")?) };
    let get_string: GetString = unsafe { std::mem::transmute(library.symbol("FcPatternGetString")?) };
    let destroy: Unary = unsafe { std::mem::transmute(library.symbol("FcPatternDestroy")?) };
    let config = std::ptr::null_mut();
    let request = unsafe { parse(c"sans-serif".as_ptr().cast()) };
    if request.is_null() {
        return None;
    }
    let mut result = 0;
    let pattern = unsafe {
        substitute(config, request, 0);
        defaults(request);
        let pattern = select(config, request, &mut result);
        destroy(request);
        pattern
    };
    if pattern.is_null() {
        return None;
    }
    let mut file = std::ptr::null();
    let path = unsafe {
        (get_string(pattern, c"file".as_ptr().cast(), 0, &mut file) == 0 && !file.is_null())
            .then(|| {
                use std::os::unix::ffi::OsStrExt;
                PathBuf::from(std::ffi::OsStr::from_bytes(std::ffi::CStr::from_ptr(file.cast()).to_bytes()))
            })
    };
    unsafe { destroy(pattern) };
    path
}
