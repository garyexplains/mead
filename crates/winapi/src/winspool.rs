//! Windows printer discovery backed by guest settings and the Linux print service.

use std::collections::HashMap;
use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};

static PRINTERS: LazyLock<Mutex<HashMap<usize, String>>> = LazyLock::new(Default::default);
static NEXT_PRINTER: AtomicUsize = AtomicUsize::new(0x6e00_0000);

fn cups() -> Option<&'static mead_host::linux_x11::HostLibrary> {
    static LIBRARY: OnceLock<Option<mead_host::linux_x11::HostLibrary>> = OnceLock::new();
    LIBRARY
        .get_or_init(|| mead_host::linux_x11::HostLibrary::load("libcups.so.2"))
        .as_ref()
}

fn default_printer() -> Option<String> {
    const WINDOWS: &str = r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows";
    let device = crate::advapi32::registry_values(WINDOWS, &["Device"])
        .ok()
        .and_then(|mut values| values.pop().flatten());
    if let Some((1, bytes)) = device {
        let name: Vec<_> = bytes
            .chunks_exact(2)
            .map(|word| u16::from_le_bytes([word[0], word[1]]))
            .take_while(|&unit| unit != 0 && unit != u16::from(b','))
            .collect();
        if !name.is_empty() {
            return Some(String::from_utf16_lossy(&name));
        }
    }

    type CupsGetDefault = unsafe extern "C" fn() -> *const c_char;
    static GET_DEFAULT: OnceLock<Option<CupsGetDefault>> = OnceLock::new();
    let get_default = GET_DEFAULT
        .get_or_init(|| {
            let symbol = cups()?.symbol("cupsGetDefault")?;
            Some(unsafe { std::mem::transmute::<usize, CupsGetDefault>(symbol) })
        })
        .as_ref()?;
    let name = unsafe { get_default() };
    if name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    (!name.is_empty()).then(|| name.into_owned())
}

pub unsafe extern "win64" fn GetDefaultPrinterW(name: *mut u16, size: *mut u32) -> i32 {
    if size.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let Some(printer) = default_printer() else {
        mead_rt::set_guest_last_error(2); // ERROR_FILE_NOT_FOUND
        return 0;
    };
    let printer: Vec<_> = printer.encode_utf16().chain([0]).collect();
    let capacity = unsafe { size.read_unaligned() };
    let needed = printer.len() as u32;
    unsafe { size.write_unaligned(needed) };
    if name.is_null() || capacity < needed {
        mead_rt::set_guest_last_error(122);
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(printer.as_ptr(), name, printer.len()) };
    1
}

#[repr(C)]
struct Destination {
    name: *const c_char,
    instance: *const c_char,
    is_default: i32,
    option_count: i32,
    options: *const DestinationOption,
}

#[repr(C)]
struct DestinationOption {
    name: *const c_char,
    value: *const c_char,
}

fn with_destinations<T: Default>(read: impl FnOnce(&[Destination]) -> T) -> T {
    type GetDests = unsafe extern "C" fn(*mut *mut Destination) -> i32;
    type FreeDests = unsafe extern "C" fn(i32, *mut Destination);
    let Some((get, free)) = cups().and_then(|library| {
        Some((
            library.symbol("cupsGetDests")?,
            library.symbol("cupsFreeDests")?,
        ))
    }) else {
        return T::default();
    };
    let get = unsafe { std::mem::transmute::<usize, GetDests>(get) };
    let free = unsafe { std::mem::transmute::<usize, FreeDests>(free) };
    let mut destinations = std::ptr::null_mut();
    let count = unsafe { get(&mut destinations) };
    if count <= 0 || destinations.is_null() {
        return T::default();
    }
    let result = read(unsafe { std::slice::from_raw_parts(destinations, count as usize) });
    unsafe { free(count, destinations) };
    result
}

fn printer_names() -> Vec<String> {
    let mut names = with_destinations(|destinations| {
        destinations
            .iter()
            .filter(|destination| destination.instance.is_null() && !destination.name.is_null())
            .map(|destination| {
                unsafe { CStr::from_ptr(destination.name) }
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>()
    });
    names.sort_unstable();
    names.dedup();
    names
}

pub unsafe extern "win64" fn EnumPrintersW(
    flags: u32,
    name: *const u16,
    level: u32,
    output: *mut u8,
    capacity: u32,
    needed: *mut u32,
    returned: *mut u32,
) -> i32 {
    if needed.is_null() || returned.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    unsafe {
        returned.write_unaligned(0);
        needed.write_unaligned(0);
    }
    const LOCAL: u32 = 2;
    const NAMED: u32 = 8;
    const CONNECTIONS: u32 = 4;
    if flags & !(LOCAL | NAMED | CONNECTIONS) != 0 || (flags & NAMED != 0 && !name.is_null()) {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let printers = if flags & (LOCAL | NAMED) != 0 {
        printer_names()
    } else {
        Vec::new()
    };
    let result = unsafe { pack_printers(&printers, level, output, capacity, needed) };
    if result != 0 {
        unsafe { returned.write_unaligned(printers.len() as u32) };
    }
    result
}

unsafe fn pack_printers(
    printers: &[String],
    level: u32,
    output: *mut u8,
    capacity: u32,
    needed: *mut u32,
) -> i32 {
    let record_size = match level {
        1 | 5 => 32,
        2 => 136,
        4 => 24,
        _ => {
            mead_rt::set_guest_last_error(124); // ERROR_INVALID_LEVEL
            return 0;
        }
    };
    let names: Vec<Vec<u16>> = printers
        .iter()
        .map(|name| name.encode_utf16().chain([0]).collect())
        .collect();
    let port: Vec<_> = "CUPS:".encode_utf16().chain([0]).collect();
    let records_size = names.len() * record_size;
    let string_size: usize = names
        .iter()
        .map(|name| {
            (name.len()
                + if matches!(level, 2 | 5) {
                    port.len()
                } else {
                    0
                })
                * 2
        })
        .sum();
    let Ok(total) = u32::try_from(records_size + string_size) else {
        mead_rt::set_guest_last_error(8);
        return 0;
    };
    unsafe { needed.write_unaligned(total) };
    if total == 0 {
        return 1;
    }
    if output.is_null() || capacity < total {
        mead_rt::set_guest_last_error(122);
        return 0;
    }
    unsafe {
        output.write_bytes(0, total as usize);
        let mut cursor = output.add(records_size);
        for (index, name) in names.iter().enumerate() {
            let record = output.add(index * record_size);
            let text = cursor;
            for &unit in name {
                cursor.cast::<u16>().write_unaligned(unit);
                cursor = cursor.add(2);
            }
            const LOCAL_ATTRIBUTE: u32 = 0x40;
            match level {
                1 => {
                    record.add(8).cast::<*mut u8>().write_unaligned(text);
                    record.add(16).cast::<*mut u8>().write_unaligned(text);
                }
                4 => {
                    record.cast::<*mut u8>().write_unaligned(text);
                    record
                        .add(16)
                        .cast::<u32>()
                        .write_unaligned(LOCAL_ATTRIBUTE);
                }
                _ => {
                    let (name_offset, port_offset, attributes_offset) =
                        if level == 2 { (8, 24, 104) } else { (0, 8, 16) };
                    record
                        .add(name_offset)
                        .cast::<*mut u8>()
                        .write_unaligned(text);
                    record
                        .add(port_offset)
                        .cast::<*mut u8>()
                        .write_unaligned(cursor);
                    record
                        .add(attributes_offset)
                        .cast::<u32>()
                        .write_unaligned(LOCAL_ATTRIBUTE);
                    for &unit in &port {
                        cursor.cast::<u16>().write_unaligned(unit);
                        cursor = cursor.add(2);
                    }
                }
            }
        }
    }
    1
}

pub unsafe extern "win64" fn OpenPrinterW(
    name: *const u16,
    output: *mut usize,
    defaults: *const u8,
) -> i32 {
    if output.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { output.write_unaligned(0) };
    if !defaults.is_null() {
        let access = unsafe { defaults.add(16).cast::<u32>().read_unaligned() };
        if access & !0x0002_0008 != 0 {
            mead_rt::set_guest_last_error(5);
            return 0;
        }
    }
    if name.is_null() {
        mead_rt::set_guest_last_error(1801);
        return 0;
    }
    let mut units = Vec::new();
    let name = loop {
        if units.len() == 32768 {
            break None;
        }
        let unit = unsafe { name.add(units.len()).read_unaligned() };
        if unit == 0 {
            break String::from_utf16(&units).ok();
        }
        units.push(unit);
    };
    let Some(name) = name.and_then(|name| {
        printer_names()
            .into_iter()
            .find(|queue| queue.eq_ignore_ascii_case(&name))
    }) else {
        mead_rt::set_guest_last_error(1801); // ERROR_INVALID_PRINTER_NAME
        return 0;
    };
    let handle = NEXT_PRINTER.fetch_add(1, Ordering::Relaxed);
    if handle >= 0x6f00_0000 {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    PRINTERS.lock().unwrap().insert(handle, name);
    unsafe { output.write_unaligned(handle) };
    1
}

pub extern "win64" fn ClosePrinter(handle: usize) -> i32 {
    if PRINTERS.lock().unwrap().remove(&handle).is_some() {
        return 1;
    }
    mead_rt::set_guest_last_error(6);
    0
}

pub unsafe extern "win64" fn GetPrinterW(
    handle: usize,
    level: u32,
    output: *mut u8,
    capacity: u32,
    needed: *mut u32,
) -> i32 {
    if needed.is_null() {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    unsafe { needed.write_unaligned(0) };
    let printer = PRINTERS.lock().unwrap().get(&handle).cloned();
    let Some(printer) = printer else {
        mead_rt::set_guest_last_error(6);
        return 0;
    };
    unsafe { pack_printers(&[printer], level, output, capacity, needed) }
}

const DEVMODEW_SIZE: usize = 220;

fn printer_options(name: &str) -> Option<HashMap<String, String>> {
    with_destinations(|destinations| {
        let queue = destinations.iter().find(|queue| {
            queue.instance.is_null()
                && !queue.name.is_null()
                && unsafe { CStr::from_ptr(queue.name) }.to_bytes() == name.as_bytes()
        });
        let mut settings = HashMap::new();
        if let Some(queue) = queue {
            if queue.option_count > 0 && !queue.options.is_null() {
                for option in unsafe {
                    std::slice::from_raw_parts(queue.options, queue.option_count as usize)
                } {
                    if !option.name.is_null() && !option.value.is_null() {
                        let key = unsafe { CStr::from_ptr(option.name) }
                            .to_string_lossy()
                            .into_owned();
                        let value = unsafe { CStr::from_ptr(option.value) }
                            .to_string_lossy()
                            .into_owned();
                        settings.insert(key, value);
                    }
                }
            }
        }
        queue.map(|_| settings)
    })
}

fn printer_devmode(name: &str) -> [u8; DEVMODEW_SIZE] {
    let settings = printer_options(name).unwrap_or_default();
    let option = |key| settings.get(key).map(String::as_str);
    let mut bytes = [0u8; DEVMODEW_SIZE];
    for (index, unit) in name
        .chars()
        .scan(0, |units, ch| {
            *units += ch.len_utf16();
            (*units <= 31).then_some(ch)
        })
        .collect::<String>()
        .encode_utf16()
        .enumerate()
    {
        bytes[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    bytes[72..76].copy_from_slice(&0x1903u32.to_le_bytes());
    let paper = match option("media") {
        Some("na_letter_8.5x11in" | "Letter") => 1,
        Some("na_legal_8.5x14in" | "Legal") => 5,
        Some("iso_a3_297x420mm" | "A3") => 8,
        _ => 9, // A4
    };
    let orientation = if option("orientation-requested") == Some("4") {
        2
    } else {
        1
    };
    let copies = option("copies")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (1..=32767).contains(value))
        .unwrap_or(1);
    let color = if option("print-color-mode") == Some("monochrome") {
        1
    } else {
        2
    };
    let duplex = match option("sides") {
        Some("two-sided-long-edge") => 2,
        Some("two-sided-short-edge") => 3,
        _ => 1,
    };
    for (offset, value) in [
        (64, 0x401u16),
        (68, DEVMODEW_SIZE as u16),
        (76, orientation),
        (78, paper),
        (86, copies),
        (92, color),
        (94, duplex),
    ] {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

pub unsafe extern "win64" fn DocumentPropertiesW(
    _window: usize,
    printer: usize,
    _name: *const u16,
    output: *mut u8,
    input: *const u8,
    mode: u32,
) -> i32 {
    let name = PRINTERS.lock().unwrap().get(&printer).cloned();
    let Some(name) = name else {
        mead_rt::set_guest_last_error(6);
        return -1;
    };
    if mode == 0 {
        return DEVMODEW_SIZE as i32;
    }
    if mode & !0xa != 0 || mode & 2 == 0 {
        mead_rt::set_guest_last_error(50);
        return -1;
    }
    if output.is_null() || (mode & 8 != 0 && input.is_null()) {
        mead_rt::set_guest_last_error(87);
        return -1;
    }
    let mut settings = printer_devmode(&name);
    if mode & 8 != 0 {
        let size = unsafe { input.add(68).cast::<u16>().read_unaligned() } as usize;
        if size < 76 {
            mead_rt::set_guest_last_error(87);
            return -1;
        }
        let fields = unsafe { input.add(72).cast::<u32>().read_unaligned() };
        for (offset, bit, max) in [
            (76, 1, 2),
            (78, 2, 118),
            (86, 0x100, 32767),
            (92, 0x800, 2),
            (94, 0x1000, 3),
        ] {
            if fields & bit != 0 && offset + 2 <= size {
                let value = unsafe { input.add(offset).cast::<u16>().read_unaligned() };
                if (1..=max).contains(&value) {
                    settings[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
                }
            }
        }
    }
    unsafe { std::ptr::copy_nonoverlapping(settings.as_ptr(), output, settings.len()) };
    1 // IDOK
}

const MEDIA: [(&str, &str, u16, [i32; 2]); 4] = [
    ("na_letter_8.5x11in", "Letter", 1, [2159, 2794]),
    ("na_legal_8.5x14in", "Legal", 5, [2159, 3556]),
    ("iso_a3_297x420mm", "A3", 8, [2970, 4200]),
    ("iso_a4_210x297mm", "A4", 9, [2100, 2970]),
];

pub unsafe extern "win64" fn DeviceCapabilitiesW(
    device: *const u16,
    _port: *const u16,
    capability: u16,
    output: *mut u8,
    _mode: *const u8,
) -> i32 {
    if device.is_null() {
        mead_rt::set_guest_last_error(87);
        return -1;
    }
    let mut units = Vec::new();
    let name = loop {
        if units.len() == 32768 {
            break None;
        }
        let unit = unsafe { device.add(units.len()).read_unaligned() };
        if unit == 0 {
            break String::from_utf16(&units).ok();
        }
        units.push(unit);
    };
    let Some(settings) = name.and_then(|name| printer_options(&name)) else {
        mead_rt::set_guest_last_error(1801);
        return -1;
    };
    let option = |key| settings.get(key).map(String::as_str).unwrap_or_default();
    match capability {
        1 => 0x1903, // DC_FIELDS
        7 => i32::from(
            [option("sides-supported"), option("sides")]
                .iter()
                .any(|value| value.contains("two-sided")),
        ),
        8 => DEVMODEW_SIZE as i32,
        9 | 11 => 0, // No driver private data or Windows driver version.
        10 => 0x401,
        17 => 90,
        18 => option("copies-supported")
            .rsplit('-')
            .next()
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|&count| count > 0)
            .unwrap_or(1),
        32 => i32::from(
            option("color-supported") == "true"
                || option("print-color-mode-supported")
                    .split(',')
                    .any(|value| value.trim() == "color")
                || option("print-color-mode") == "color",
        ),
        2 | 3 | 16 => {
            let mut media = Vec::new();
            for value in option("media-supported")
                .split(',')
                .chain([option("media")])
            {
                if let Some(entry) = MEDIA.iter().find(|entry| {
                    value.trim().eq_ignore_ascii_case(entry.0)
                        || value.trim().eq_ignore_ascii_case(entry.1)
                }) {
                    if !media.contains(&entry) {
                        media.push(entry);
                    }
                }
            }
            if media.is_empty() {
                media.push(&MEDIA[3]);
            }
            if !output.is_null() {
                for (index, &(_, label, id, dimensions)) in media.iter().enumerate() {
                    unsafe {
                        match capability {
                            2 => output.cast::<u16>().add(index).write_unaligned(*id),
                            3 => output
                                .cast::<[i32; 2]>()
                                .add(index)
                                .write_unaligned(*dimensions),
                            _ => {
                                let name = output.add(index * 128);
                                name.write_bytes(0, 128);
                                for (offset, unit) in label.encode_utf16().enumerate() {
                                    name.cast::<u16>().add(offset).write_unaligned(unit);
                                }
                            }
                        }
                    }
                }
            }
            media.len() as i32
        }
        _ => -1,
    }
}

/// Public printer settings shared by GDI's CreateDCW and ResetDCW.
#[derive(Clone, Copy)]
pub(crate) struct PrinterMode {
    paper: [i32; 2], // Tenths of a millimeter, before orientation.
    landscape: bool,
    dpi: [i32; 2],
    color: bool,
}

impl Default for PrinterMode {
    fn default() -> Self {
        Self { paper: MEDIA[3].3, landscape: false, dpi: [300, 300], color: true }
    }
}

pub(crate) fn dc_defaults(name: &str) -> Option<PrinterMode> {
    let settings = printer_options(name)?;
    let mut mode = PrinterMode::default();
    if let Some(media) = settings.get("media") {
        if let Some(entry) = MEDIA.iter().find(|entry| media == entry.0 || media == entry.1) {
            mode.paper = entry.3;
        }
    }
    mode.landscape = settings.get("orientation-requested").is_some_and(|value| value == "4");
    mode.color = settings.get("print-color-mode").is_none_or(|value| value != "monochrome");
    if let Some(dpi) = settings.get("printer-resolution").and_then(|value| value.strip_suffix("dpi")) {
        let (x, y) = dpi.split_once('x').unwrap_or((dpi, dpi));
        if let (Ok(x), Ok(y)) = (x.parse::<i32>(), y.parse::<i32>()) {
            if (1..=32767).contains(&x) && (1..=32767).contains(&y) {
                mode.dpi = [x, y];
            }
        }
    }
    Some(mode)
}

impl PrinterMode {
    pub(crate) unsafe fn apply(mut self, mode: *const u8) -> Result<Self, u32> {
        if mode.is_null() {
            return Ok(self);
        }
        let size = usize::from(unsafe { mode.add(68).cast::<u16>().read_unaligned() });
        if size < 76 {
            return Err(87);
        }
        let fields = unsafe { mode.add(72).cast::<u32>().read_unaligned() };
        let field = |bit, offset: usize| -> Result<Option<i16>, u32> {
            if fields & bit == 0 {
                return Ok(None);
            }
            if size < offset + 2 {
                return Err(87);
            }
            Ok(Some(unsafe { mode.add(offset).cast::<i16>().read_unaligned() }))
        };
        if let Some(orientation) = field(1, 76)? {
            self.landscape = match orientation {
                1 => false,
                2 => true,
                _ => return Err(87),
            };
        }
        let paper = field(2, 78)?;
        let length = field(4, 80)?;
        let width = field(8, 82)?;
        if let Some(paper) = paper {
            if let Some(entry) = MEDIA.iter().find(|entry| entry.2 as i16 == paper) {
                self.paper = entry.3;
            } else if (width.is_none() || length.is_none()) && paper > 0 {
                return Err(50);
            }
        }
        for (dimension, value) in self.paper.iter_mut().zip([width, length]) {
            if let Some(value) = value {
                if value <= 0 {
                    return Err(87);
                }
                *dimension = i32::from(value);
            }
        }
        if let Some(resolution) = field(0x400, 90)?.filter(|value| *value > 0) {
            self.dpi = [i32::from(resolution); 2];
        }
        if let Some(resolution) = field(0x2000, 96)?.filter(|value| *value > 0) {
            self.dpi[1] = i32::from(resolution);
        }
        if let Some(color) = field(0x800, 92)? {
            self.color = match color {
                1 => false,
                2 => true,
                _ => return Err(87),
            };
        }
        Ok(self)
    }

    pub(crate) fn caps(self, index: i32) -> i32 {
        let [width, height] = if self.landscape {
            [self.paper[1], self.paper[0]]
        } else {
            self.paper
        };
        // CUPS destination defaults do not include the hardware's margins.
        let pixels = |distance: i32, dpi: i32| (distance * dpi + 127) / 254;
        match index {
            2 => 2, // DT_RASPRINTER
            4 => (width + 5) / 10,
            6 => (height + 5) / 10,
            8 | 110 | 118 => pixels(width, self.dpi[0]),
            10 | 111 | 117 => pixels(height, self.dpi[1]),
            12 | 108 => if self.color { 24 } else { 1 },
            14 => 1,
            24 => if self.color { -1 } else { 2 },
            88 => self.dpi[0],
            90 => self.dpi[1],
            _ => 0,
        }
    }
}
