//! Stream format negotiation and presentation stream selection.

use super::{
    INVALID, POINTER, Unknown,
    media_type::{self, MediaType},
    topology_node::write_output,
};
use std::sync::{Arc, Mutex, OnceLock};

const IUNKNOWN: u128 = 0x46000000000000c00000000000000000;
const HANDLER: u128 = 0xf5ad6eed16aa23814e1e4b07e93dcf6c;
const STREAM: u128 = 0x3859c0470fd84bab45f59dbb56c03d9c;
const PRESENTATION: u128 = 0x36a579a4a7f37fa14db624d703cb2711;
const NOT_INITIALIZED: i32 = 0xc00d36b6u32 as i32;
const INVALID_TYPE: i32 = 0xc00d36b4u32 as i32;
const INVALID_INDEX: i32 = 0xc00d36bfu32 as i32;
const NO_INTERFACE: i32 = 0x80004002u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;

#[repr(C)]
pub(super) struct Stream {
    attributes: MediaType,
    handler: &'static HandlerTable,
    id: u32,
    formats: Vec<Arc<Unknown>>,
    current: Mutex<Option<Arc<Unknown>>>,
}

#[repr(C)]
struct HandlerTable {
    query: unsafe extern "win64" fn(usize, *const u128, *mut usize) -> i32,
    add_ref: unsafe extern "win64" fn(usize) -> u32,
    release: unsafe extern "win64" fn(usize) -> u32,
    supported: unsafe extern "win64" fn(usize, usize, *mut usize) -> i32,
    count: unsafe extern "win64" fn(usize, *mut u32) -> i32,
    by_index: unsafe extern "win64" fn(usize, u32, *mut usize) -> i32,
    set_current: unsafe extern "win64" fn(usize, usize) -> i32,
    get_current: unsafe extern "win64" fn(usize, *mut usize) -> i32,
    major_type: unsafe extern "win64" fn(usize, *mut u128) -> i32,
}

static HANDLER_TABLE: HandlerTable = HandlerTable {
    query: handler_query,
    add_ref: handler_add_ref,
    release: handler_release,
    supported,
    count: format_count,
    by_index: format_by_index,
    set_current,
    get_current,
    major_type,
};

pub(super) fn stream_vtable() -> &'static [usize; 35] {
    static TABLE: OnceLock<[usize; 35]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 35];
        table[..33].copy_from_slice(media_type::attributes_vtable());
        table[0] = stream_query as *const () as usize;
        table[2] = stream_release as *const () as usize;
        table[33] = stream_id as *const () as usize;
        table[34] = get_handler as *const () as usize;
        table
    })
}

pub unsafe extern "win64" fn MFCreateStreamDescriptor(
    stream_id: u32,
    count: u32,
    media_types: *const usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if count == 0 {
        return INVALID;
    }
    let formats = match unsafe { retain_array(count, media_types) } {
        Ok(formats) => formats,
        Err(status) => return status,
    };
    let object = Box::new(Stream {
        attributes: MediaType::new(stream_vtable().as_ptr()),
        handler: &HANDLER_TABLE,
        id: stream_id,
        formats,
        current: Mutex::new(None),
    });
    write_output(output, Box::into_raw(object) as usize)
}

unsafe fn retain_array(count: u32, input: *const usize) -> Result<Vec<Arc<Unknown>>, i32> {
    if count != 0 && input.is_null() {
        return Err(POINTER);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count as usize)
        .map_err(|_| OUT_OF_MEMORY)?;
    for index in 0..count as usize {
        let pointer = unsafe { input.add(index).read_unaligned() };
        let entry = unsafe { Unknown::retain(pointer) }.ok_or(POINTER)?;
        entries.push(Arc::new(entry));
    }
    Ok(entries)
}

unsafe extern "win64" fn stream_query(this: &Stream, iid: *const u128, output: *mut usize) -> i32 {
    if !iid.is_null() && !output.is_null() && unsafe { iid.read_unaligned() } == STREAM {
        media_type::add_ref(&this.attributes);
        return write_output(output, this as *const Stream as usize);
    }
    unsafe { media_type::query(&this.attributes, iid, output) }
}

unsafe extern "win64" fn stream_release(this: *mut Stream) -> u32 {
    let refs = unsafe { (*this).attributes.release_ref() };
    if refs == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    refs
}

extern "win64" fn stream_id(this: &Stream, output: *mut u32) -> i32 {
    write_output(output, this.id)
}

pub(super) extern "win64" fn get_handler(this: &Stream, output: *mut usize) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    media_type::add_ref(&this.attributes);
    write_output(output, &this.handler as *const _ as usize)
}

unsafe fn parent(handler: usize) -> *mut Stream {
    unsafe {
        (handler as *mut u8)
            .sub(std::mem::offset_of!(Stream, handler))
            .cast()
    }
}

unsafe extern "win64" fn handler_query(
    handler: usize,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    if iid.is_null() {
        return POINTER;
    }
    let this = unsafe { &*parent(handler) };
    match unsafe { iid.read_unaligned() } {
        HANDLER | IUNKNOWN => get_handler(this, output),
        _ => NO_INTERFACE,
    }
}

unsafe extern "win64" fn handler_add_ref(handler: usize) -> u32 {
    media_type::add_ref(unsafe { &(*parent(handler)).attributes })
}

unsafe extern "win64" fn handler_release(handler: usize) -> u32 {
    unsafe { stream_release(parent(handler)) }
}

unsafe fn formats_match(provided: usize, supported: usize) -> bool {
    if provided == supported {
        return true;
    }
    let table = unsafe { *(provided as *const *const usize) };
    let mut flags = 0u32;
    let status = unsafe {
        crate::user32::call_guest_win64(
            table.add(35).read(),
            provided,
            supported,
            &mut flags as *mut u32 as usize,
            0,
        ) as i32
    };
    status >= 0 && (status == 0 || flags & 3 == 3)
}

unsafe extern "win64" fn supported(handler: usize, provided: usize, closest: *mut usize) -> i32 {
    if !closest.is_null() {
        write_output(closest, 0);
    }
    if provided == 0 {
        return POINTER;
    }
    let this = unsafe { &*parent(handler) };
    let current = this.current.lock().unwrap().clone();
    if current
        .iter()
        .chain(&this.formats)
        .any(|format| unsafe { formats_match(provided, format.0) })
    {
        0
    } else {
        INVALID_TYPE
    }
}

unsafe extern "win64" fn format_count(handler: usize, output: *mut u32) -> i32 {
    write_output(output, unsafe { (*parent(handler)).formats.len() as u32 })
}

unsafe fn return_format(output: *mut usize, format: Option<&Unknown>, missing: i32) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    if let Some(format) = format {
        write_output(output, unsafe { format.copy_pointer() })
    } else {
        write_output(output, 0);
        missing
    }
}

unsafe extern "win64" fn format_by_index(handler: usize, index: u32, output: *mut usize) -> i32 {
    let this = unsafe { &*parent(handler) };
    unsafe {
        return_format(
            output,
            this.formats.get(index as usize).map(Arc::as_ref),
            INVALID_INDEX,
        )
    }
}

pub(super) unsafe extern "win64" fn set_current(handler: usize, provided: usize) -> i32 {
    let Some(replacement) = (unsafe { Unknown::retain(provided) }).map(Arc::new) else {
        return POINTER;
    };
    let this = unsafe { &*parent(handler) };
    let previous = this.current.lock().unwrap().replace(replacement);
    drop(previous);
    0
}

unsafe extern "win64" fn get_current(handler: usize, output: *mut usize) -> i32 {
    let this = unsafe { &*parent(handler) };
    let current = this.current.lock().unwrap().clone();
    unsafe { return_format(output, current.as_deref(), NOT_INITIALIZED) }
}

unsafe extern "win64" fn major_type(handler: usize, output: *mut u128) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    let this = unsafe { &*parent(handler) };
    let current = this.current.lock().unwrap().clone();
    let format = current.as_ref().unwrap_or(&this.formats[0]);
    let table = unsafe { *(format.0 as *const *const usize) };
    unsafe {
        crate::user32::call_guest_win64(table.add(33).read(), format.0, output as usize, 0, 0)
            as i32
    }
}

#[repr(C)]
pub(super) struct Presentation {
    attributes: MediaType,
    streams: Vec<Arc<Unknown>>,
    selected: Mutex<Vec<bool>>,
}

pub(super) fn presentation_vtable() -> &'static [usize; 38] {
    static TABLE: OnceLock<[usize; 38]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0; 38];
        table[..33].copy_from_slice(media_type::attributes_vtable());
        table[0] = presentation_query as *const () as usize;
        table[2] = presentation_release as *const () as usize;
        table[33] = stream_count as *const () as usize;
        table[34] = get_stream as *const () as usize;
        table[35] = select_stream as *const () as usize;
        table[36] = deselect_stream as *const () as usize;
        table[37] = clone_presentation as *const () as usize;
        table
    })
}

pub unsafe extern "win64" fn MFCreatePresentationDescriptor(
    count: u32,
    streams: *const usize,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let streams = match unsafe { retain_array(count, streams) } {
        Ok(streams) => streams,
        Err(status) => return status,
    };
    let descriptor = Box::new(Presentation {
        attributes: MediaType::new(presentation_vtable().as_ptr()),
        selected: Mutex::new(vec![false; streams.len()]),
        streams,
    });
    write_output(output, Box::into_raw(descriptor) as usize)
}

unsafe extern "win64" fn presentation_query(
    this: &Presentation,
    iid: *const u128,
    output: *mut usize,
) -> i32 {
    if !iid.is_null() && !output.is_null() && unsafe { iid.read_unaligned() } == PRESENTATION {
        media_type::add_ref(&this.attributes);
        return write_output(output, this as *const Presentation as usize);
    }
    unsafe { media_type::query(&this.attributes, iid, output) }
}

unsafe extern "win64" fn presentation_release(this: *mut Presentation) -> u32 {
    let refs = unsafe { (*this).attributes.release_ref() };
    if refs == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    refs
}

extern "win64" fn stream_count(this: &Presentation, output: *mut u32) -> i32 {
    write_output(output, this.streams.len() as u32)
}

pub(super) unsafe extern "win64" fn get_stream(
    this: &Presentation,
    index: u32,
    selected: *mut i32,
    output: *mut usize,
) -> i32 {
    if selected.is_null() || output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let index = index as usize;
    let Some(stream) = this.streams.get(index) else {
        return INVALID_INDEX;
    };
    write_output(selected, i32::from(this.selected.lock().unwrap()[index]));
    write_output(output, unsafe { stream.copy_pointer() })
}

fn set_selection(this: &Presentation, index: u32, select: bool) -> i32 {
    let mut selected = this.selected.lock().unwrap();
    let Some(entry) = selected.get_mut(index as usize) else {
        return INVALID_INDEX;
    };
    *entry = select;
    0
}

pub(super) extern "win64" fn select_stream(this: &Presentation, index: u32) -> i32 {
    set_selection(this, index, true)
}
extern "win64" fn deselect_stream(this: &Presentation, index: u32) -> i32 {
    set_selection(this, index, false)
}

pub(super) unsafe extern "win64" fn clone_presentation(
    this: &Presentation,
    output: *mut usize,
) -> i32 {
    if output.is_null() {
        return POINTER;
    }
    write_output(output, 0);
    let descriptor = Box::new(Presentation {
        attributes: MediaType::new(presentation_vtable().as_ptr()),
        selected: Mutex::new(this.selected.lock().unwrap().clone()),
        streams: this.streams.clone(),
    });
    let status = unsafe { media_type::copy_all(&this.attributes, &descriptor.attributes) };
    if status < 0 {
        return status;
    }
    write_output(output, Box::into_raw(descriptor) as usize)
}

#[test]
fn presentation_clone_has_independent_selection_and_shared_stream() {
    unsafe {
        let (mut media, mut stream, mut presentation, mut copy, mut handler) = (0, 0, 0, 0, 0);
        assert_eq!(media_type::MFCreateMediaType(&mut media), 0);
        let media = Unknown(media);
        assert_eq!(MFCreateStreamDescriptor(17, 1, &media.0, &mut stream), 0);
        let stream = Unknown(stream);
        let object = &*(stream.0 as *const Stream);
        let mut identifier = 0;
        assert_eq!(stream_id(object, &mut identifier), 0);
        assert_eq!(identifier, 17);
        assert_eq!(get_handler(object, &mut handler), 0);
        let handler = Unknown(handler);
        let mut current = 0;
        assert_eq!(get_current(handler.0, &mut current), NOT_INITIALIZED);
        assert_eq!(set_current(handler.0, media.0), 0);
        assert_eq!(get_current(handler.0, &mut current), 0);
        assert_eq!(current, media.0);
        drop(Unknown(current));
        let mut identity = 0;
        assert_eq!(handler_query(handler.0, &HANDLER, &mut identity), 0);
        assert_eq!(identity, handler.0);
        drop(Unknown(identity));

        assert_eq!(
            MFCreatePresentationDescriptor(1, &stream.0, &mut presentation),
            0
        );
        let presentation = Unknown(presentation);
        let original = &*(presentation.0 as *const Presentation);
        assert_eq!(select_stream(original, 0), 0);
        assert_eq!(clone_presentation(original, &mut copy), 0);
        let copy = Unknown(copy);
        let duplicate = &*(copy.0 as *const Presentation);
        assert_eq!(deselect_stream(duplicate, 0), 0);
        for (descriptor, expected) in [(original, 1), (duplicate, 0)] {
            let mut selected = -1;
            let mut item = 0;
            assert_eq!(get_stream(descriptor, 0, &mut selected, &mut item), 0);
            assert_eq!((selected, item), (expected, stream.0));
            drop(Unknown(item));
        }
    }
}
