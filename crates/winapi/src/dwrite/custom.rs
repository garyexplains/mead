//! Custom DirectWrite loaders used to pass installed guest fonts between processes.
use super::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const E_FAIL: i32 = 0x8000_4005u32 as i32;
const DWRITE_E_ALREADYREGISTERED: i32 = 0x8898_5006u32 as i32;

struct GuestObject(usize);

unsafe fn method(object: usize, slot: usize) -> *const () {
    let table = unsafe { (object as *const *const *const ()).read() };
    unsafe { table.add(slot).read() }
}

impl GuestObject {
    unsafe fn retain(object: usize) -> Self {
        let add_ref: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(method(object, 1)) };
        unsafe { add_ref(object) };
        Self(object)
    }
}

impl Drop for GuestObject {
    fn drop(&mut self) {
        let release: unsafe extern "win64" fn(usize) -> u32 =
            unsafe { std::mem::transmute(method(self.0, 2)) };
        unsafe { release(self.0) };
    }
}

type LoaderTable = Mutex<HashMap<usize, Arc<GuestObject>>>;

#[derive(Default)]
pub(super) struct Loaders {
    collections: LoaderTable,
    files: LoaderTable,
}

unsafe fn loaders<'a>(factory: *mut Object) -> &'a Loaders {
    let Payload::Factory(loaders) = (unsafe { &(*factory).payload }) else {
        unreachable!()
    };
    loaders
}

unsafe fn register(table: &LoaderTable, loader: usize) -> i32 {
    if loader == 0 {
        return E_INVALIDARG;
    }
    let retained = Arc::new(unsafe { GuestObject::retain(loader) });
    let mut entries = table.lock().unwrap();
    if let std::collections::hash_map::Entry::Vacant(entry) = entries.entry(loader) {
        entry.insert(retained);
        return 0;
    }
    DWRITE_E_ALREADYREGISTERED
}

fn unregister(table: &LoaderTable, loader: usize) -> i32 {
    let removed = table.lock().unwrap().remove(&loader);
    if removed.is_some() {
        0
    } else {
        E_INVALIDARG
    }
}

macro_rules! registration {
    ($register:ident, $unregister:ident, $kind:ident) => {
        pub(super) unsafe extern "win64" fn $register(factory: *mut Object, loader: usize) -> i32 {
            unsafe { register(&loaders(factory).$kind, loader) }
        }

        pub(super) unsafe extern "win64" fn $unregister(
            factory: *mut Object,
            loader: usize,
        ) -> i32 {
            unregister(&unsafe { loaders(factory) }.$kind, loader)
        }
    };
}

registration!(register_collection, unregister_collection, collections);
registration!(register_file, unregister_file, files);

pub(super) unsafe extern "win64" fn custom_collection(
    factory: *mut Object,
    loader: usize,
    key: *const u8,
    size: u32,
    out: *mut *mut Object,
) -> i32 {
    let result = unsafe { custom_collection_inner(factory, loader, key, size, out) };
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        mead_rt::log(format_args!(
            "DirectWrite custom_collection(key size={size}) -> {result:#010x}"
        ));
    }
    result
}

unsafe fn custom_collection_inner(
    factory: *mut Object,
    loader: usize,
    key: *const u8,
    size: u32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() || (key.is_null() && size != 0) {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let retained = unsafe { loaders(factory) }
        .collections
        .lock()
        .unwrap()
        .get(&loader)
        .cloned();
    let Some(loader) = retained else {
        return E_INVALIDARG;
    };
    let enumerate: unsafe extern "win64" fn(usize, *mut Object, *const u8, u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(loader.0, 3)) };
    let mut enumerator = 0;
    let result = unsafe { enumerate(loader.0, factory, key, size, &mut enumerator) };
    if result < 0 || enumerator == 0 {
        return if result < 0 { result } else { E_FAIL };
    }
    let enumerator = GuestObject(enumerator);
    let move_next: unsafe extern "win64" fn(usize, *mut i32) -> i32 =
        unsafe { std::mem::transmute(method(enumerator.0, 3)) };
    let current_file: unsafe extern "win64" fn(usize, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(enumerator.0, 4)) };
    let mut selected = Vec::new();
    loop {
        let mut next = 0;
        let result = unsafe { move_next(enumerator.0, &mut next) };
        if result < 0 {
            return result;
        }
        if next == 0 {
            break;
        }
        let mut file = 0;
        let result = unsafe { current_file(enumerator.0, &mut file) };
        if result < 0 || file == 0 {
            return if result < 0 { result } else { E_FAIL };
        }
        let file = GuestObject(file);
        let object = file.0 as *mut Object;
        if unsafe { (*object).vtable } != FILE_VTABLE.0.as_ptr() {
            return E_NOTIMPL;
        }
        let Payload::File(font, _) = (unsafe { &(*object).payload }) else {
            unreachable!()
        };
        selected.push(font.clone());
    }
    unsafe { create(out, Payload::Collection(group_families(selected))) }
}

pub(super) unsafe extern "win64" fn custom_file(
    factory: *mut Object,
    key: *const u8,
    size: u32,
    loader: usize,
    out: *mut *mut Object,
) -> i32 {
    let result = unsafe { custom_file_inner(factory, key, size, loader, out) };
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        mead_rt::log(format_args!(
            "DirectWrite custom_file(key size={size}) -> {result:#010x}"
        ));
    }
    result
}

unsafe fn custom_file_inner(
    factory: *mut Object,
    key: *const u8,
    size: u32,
    loader: usize,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() || (key.is_null() && size != 0) {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    let retained = unsafe { loaders(factory) }
        .files
        .lock()
        .unwrap()
        .get(&loader)
        .cloned();
    let Some(loader) = retained else {
        return E_INVALIDARG;
    };
    let create_stream: unsafe extern "win64" fn(usize, *const u8, u32, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(loader.0, 3)) };
    let mut stream = 0;
    let result = unsafe { create_stream(loader.0, key, size, &mut stream) };
    if result < 0 || stream == 0 {
        return if result < 0 { result } else { E_FAIL };
    }
    let stream = GuestObject(stream);
    let size: unsafe extern "win64" fn(usize, *mut u64) -> i32 =
        unsafe { std::mem::transmute(method(stream.0, 5)) };
    let mut length = 0;
    let result = unsafe { size(stream.0, &mut length) };
    if result < 0 {
        return result;
    }
    if !(1..=64 * 1024 * 1024).contains(&length) {
        return DWRITE_E_FILEFORMAT;
    }
    let read: unsafe extern "win64" fn(usize, *mut *const u8, u64, u64, *mut usize) -> i32 =
        unsafe { std::mem::transmute(method(stream.0, 3)) };
    let release_fragment: unsafe extern "win64" fn(usize, usize) =
        unsafe { std::mem::transmute(method(stream.0, 4)) };
    let mut bytes = ptr::null();
    let mut context = 0;
    let result = unsafe { read(stream.0, &mut bytes, 0, length, &mut context) };
    if result < 0 {
        return result;
    }
    let font = if bytes.is_null() {
        None
    } else {
        let fragment = unsafe { std::slice::from_raw_parts(bytes, length as usize) };
        let installed = fonts().iter().find(|font| {
            std::fs::metadata(&font.path).is_ok_and(|metadata| metadata.len() == length)
                && std::fs::read(&font.path).is_ok_and(|data| data == fragment)
        });
        match installed {
            Some(font) => Some(Font::Installed(font)),
            None => {
                sfnt::metadata(fragment).map(|metadata| Font::Memory(metadata, Arc::from(fragment)))
            }
        }
    };
    unsafe { release_fragment(stream.0, context) };
    if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
        mead_rt::log(format_args!(
            "DirectWrite custom stream length={length}, family={:?}",
            font.as_ref().map(|font| &font.metadata().family)
        ));
    }
    let Some(font) = font else {
        return DWRITE_E_FILEFORMAT;
    };
    unsafe { create_file(Arc::new(font), out) }
}
