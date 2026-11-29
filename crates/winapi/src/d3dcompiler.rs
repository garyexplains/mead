//! Linux shader compiler entry points and a DXBC emitter for constant shaders.
pub(crate) mod dxbc;

use std::{
    ffi::CStr,
    ptr,
    sync::atomic::{AtomicU32, Ordering},
};

const E_NOTIMPL: i32 = 0x80004001u32 as i32;
const E_NOINTERFACE: i32 = 0x80004002u32 as i32;
const E_POINTER: i32 = 0x80004003u32 as i32;
const E_INVALIDARG: i32 = 0x80070057u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007000eu32 as i32;
const UNKNOWN: u128 = 0x46000000000000c00000000000000000;
const BLOB: u128 = 0x02013a9c980d58ac40e251958ba5fb08;

#[repr(C)]
struct BlobVtable {
    query: unsafe extern "win64" fn(*mut Blob, *const u128, *mut *mut Blob) -> i32,
    add_ref: unsafe extern "win64" fn(*mut Blob) -> u32,
    release: unsafe extern "win64" fn(*mut Blob) -> u32,
    buffer: unsafe extern "win64" fn(*mut Blob) -> *mut u8,
    size: unsafe extern "win64" fn(*mut Blob) -> usize,
}

#[repr(C)]
pub(crate) struct Blob {
    vtable: &'static BlobVtable,
    references: AtomicU32,
    data: *mut u8,
    size: usize,
}

impl Blob {
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> *mut Self {
        static VTABLE: BlobVtable = BlobVtable {
            query,
            add_ref,
            release,
            buffer,
            size,
        };
        let data = Box::into_raw(bytes.into_boxed_slice());
        Box::into_raw(Box::new(Self {
            vtable: &VTABLE,
            references: AtomicU32::new(1),
            data: data.cast(),
            size: data.len(),
        }))
    }
}

impl Drop for Blob {
    fn drop(&mut self) {
        unsafe {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                self.data, self.size,
            )))
        };
    }
}

unsafe extern "win64" fn query(blob: *mut Blob, iid: *const u128, out: *mut *mut Blob) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(ptr::null_mut()) };
    if iid.is_null() {
        return E_INVALIDARG;
    }
    if !matches!(unsafe { iid.read_unaligned() }, UNKNOWN | BLOB) {
        return E_NOINTERFACE;
    }
    unsafe {
        add_ref(blob);
        out.write(blob);
    }
    0
}

unsafe extern "win64" fn add_ref(blob: *mut Blob) -> u32 {
    unsafe { (*blob).references.fetch_add(1, Ordering::Relaxed) + 1 }
}

pub(crate) unsafe extern "win64" fn release(blob: *mut Blob) -> u32 {
    let remaining = unsafe { (*blob).references.fetch_sub(1, Ordering::Release) - 1 };
    if remaining == 0 {
        std::sync::atomic::fence(Ordering::Acquire);
        unsafe { drop(Box::from_raw(blob)) };
    }
    remaining
}

pub(crate) unsafe extern "win64" fn buffer(blob: *mut Blob) -> *mut u8 {
    unsafe { (*blob).data }
}

pub(crate) unsafe extern "win64" fn size(blob: *mut Blob) -> usize {
    unsafe { (*blob).size }
}

pub(crate) unsafe extern "win64" fn D3DCreateBlob(size: usize, out: *mut *mut Blob) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(ptr::null_mut()) };
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(size).is_err() {
        return E_OUTOFMEMORY;
    }
    bytes.resize(size, 0);
    unsafe { out.write(Blob::from_bytes(bytes)) };
    0
}

pub(crate) unsafe extern "win64" fn D3DCompile(
    source: *const u8,
    size: usize,
    _name: *const u8,
    defines: *const usize,
    include: *const (),
    entry: *const u8,
    target: *const u8,
    _flags: u32,
    effect_flags: u32,
    code: *mut *mut Blob,
    diagnostics: *mut *mut Blob,
) -> i32 {
    if !diagnostics.is_null() {
        unsafe { diagnostics.write(ptr::null_mut()) };
    }
    if code.is_null() {
        return E_POINTER;
    }
    unsafe { code.write(ptr::null_mut()) };
    if source.is_null()
        || size == 0
        || size > isize::MAX as usize
        || entry.is_null()
        || target.is_null()
    {
        return E_INVALIDARG;
    }
    let entry = unsafe { CStr::from_ptr(entry.cast()) };
    let target = unsafe { CStr::from_ptr(target.cast()) };
    mead_rt::log!(format_args!(
        "D3DCompile(entry={entry:?}, profile={target:?}, bytes={size})"
    ));
    let bytes = unsafe { std::slice::from_raw_parts(source, size) };
    if include.is_null()
        && effect_flags == 0
        && (defines.is_null() || unsafe { defines.read_unaligned() == 0 })
    {
        if let Some(shader) =
            crate::d3d12::ui_shader::compile(entry.to_bytes(), target.to_bytes(), bytes)
        {
            unsafe { code.write(Blob::from_bytes(shader.to_vec())) };
            return 0;
        }
    }
    if target.to_bytes() == b"cs_5_1"
        && entry.to_bytes() == b"main"
        && include.is_null()
        && effect_flags == 0
        && (defines.is_null() || unsafe { defines.read_unaligned() == 0 })
    {
        if let Some(shader) = crate::d3d12::indirect_shader::compile(bytes) {
            unsafe { code.write(Blob::from_bytes(shader)) };
            return 0;
        }
    }
    let color = if target.to_bytes() == b"ps_5_0"
        && include.is_null()
        && effect_flags == 0
        && (defines.is_null() || unsafe { defines.read_unaligned() == 0 })
    {
        std::str::from_utf8(bytes)
            .ok()
            .zip(entry.to_str().ok())
            .and_then(|(source, entry)| constant_color(source, entry))
    } else {
        None
    };
    let Some(color) = color else {
        if !diagnostics.is_null() {
            let message =
                b"Mead shader compiler supports constant float4 pixel shaders (ps_5_0).\n\0";
            unsafe { diagnostics.write(Blob::from_bytes(message.to_vec())) };
        }
        return E_NOTIMPL;
    };
    unsafe { code.write(Blob::from_bytes(dxbc::constant_pixel(color))) };
    0
}

fn constant_color(source: &str, entry: &str) -> Option<[f32; 4]> {
    let mut tokens = Vec::new();
    let mut rest = source.trim_end_matches('\0');
    while let Some(first) = rest.chars().next() {
        if let Some(after_comment) = rest.strip_prefix("//") {
            rest = after_comment.split_once('\n').map_or("", |(_, line)| line);
        } else if let Some(after_comment) = rest.strip_prefix("/*") {
            rest = after_comment.split_once("*/")?.1;
        } else if first.is_ascii_whitespace() {
            rest = &rest[1..];
        } else if "():{},;".contains(first) {
            tokens.push(&rest[..1]);
            rest = &rest[1..];
        } else {
            let end = rest
                .find(|ch: char| ch.is_ascii_whitespace() || "():{},;/".contains(ch))
                .unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            tokens.push(&rest[..end]);
            rest = &rest[end..];
        }
        if tokens.len() > 21 {
            return None;
        }
    }
    let [
        "float4",
        name,
        "(",
        ")",
        ":",
        semantic,
        "{",
        "return",
        "float4",
        "(",
        red,
        ",",
        green,
        ",",
        blue,
        ",",
        alpha,
        ")",
        ";",
        "}",
    ] = tokens.as_slice()
    else {
        return None;
    };
    if *name != entry
        || !["SV_Target", "SV_Target0"]
            .iter()
            .any(|value| value.eq_ignore_ascii_case(semantic))
    {
        return None;
    }
    let mut color = [0.0; 4];
    for (channel, literal) in color.iter_mut().zip([red, green, blue, alpha]) {
        let literal = literal.strip_suffix(['f', 'F']).unwrap_or(literal);
        *channel = literal.parse::<f32>().ok()?;
        if !channel.is_finite() {
            return None;
        }
    }
    Some(color)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Compile = unsafe extern "win64" fn(
        *const u8,
        usize,
        *const u8,
        *const usize,
        *const (),
        *const u8,
        *const u8,
        u32,
        u32,
        *mut *mut Blob,
        *mut *mut Blob,
    ) -> i32;

    #[test]
    fn resolves_and_compiles_a_constant_pixel_shader() {
        unsafe {
            let module = "d3dcompiler_47.dll"
                .encode_utf16()
                .chain([0])
                .collect::<Vec<_>>();
            let module = crate::kernel32::LoadLibraryExW(module.as_ptr(), 0, 0);
            assert_ne!(module, 0);
            let address = crate::kernel32::GetProcAddress(module, c"D3DCompile".as_ptr().cast());
            assert_ne!(address, 0);
            let compile: Compile = std::mem::transmute(address);
            let shader = b"/* green */ float4 main() : SV_Target0 { return float4(0, 1.f, 0, 1); }";
            let mut code = ptr::null_mut();
            let mut errors = ptr::null_mut();
            assert_eq!(
                compile(
                    shader.as_ptr(),
                    shader.len(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    c"main".as_ptr().cast(),
                    c"ps_5_0".as_ptr().cast(),
                    0,
                    0,
                    &mut code,
                    &mut errors,
                ),
                0
            );
            assert!(errors.is_null());
            assert!(!code.is_null());
            let api = (*code).vtable;
            let mut identity = ptr::null_mut();
            assert_eq!((api.query)(code, &BLOB, &mut identity), 0);
            assert_eq!(identity, code);
            let data = std::slice::from_raw_parts((api.buffer)(code), (api.size)(code));
            assert_eq!(&data[..4], b"DXBC");
            let word = |offset| u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
            assert_eq!(word(24) as usize, data.len());
            let shader = word(40) as usize;
            assert_eq!(&data[shader..shader + 4], b"SHEX");
            assert_eq!(word(shader + 8), 0x50);
            assert_eq!(word(shader + 12) * 4, word(shader + 4));
            assert_eq!(word(shader + 48), 1.0f32.to_bits());
            assert_eq!((api.release)(identity), 1);
            assert_eq!((api.release)(code), 0);
        }
    }

    #[test]
    fn unsupported_shader_returns_diagnostics_without_bytecode() {
        unsafe {
            let shader = b"float4 main(float4 a : COLOR) : SV_Target { return a; }";
            let mut code = ptr::null_mut();
            let mut errors = ptr::null_mut();
            assert_eq!(
                D3DCompile(
                    shader.as_ptr(),
                    shader.len(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    c"main".as_ptr().cast(),
                    c"ps_5_0".as_ptr().cast(),
                    0,
                    0,
                    &mut code,
                    &mut errors,
                ),
                E_NOTIMPL
            );
            assert!(code.is_null());
            assert!(!errors.is_null());
            let message = CStr::from_ptr(buffer(errors).cast()).to_str().unwrap();
            assert!(message.contains("ps_5_0"));
            assert_eq!(release(errors), 0);
        }
    }
}
