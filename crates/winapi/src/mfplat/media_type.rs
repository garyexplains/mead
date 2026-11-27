use std::collections::BTreeMap;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicU32, Ordering},
};

use super::{INVALID, POINTER};

const NOT_FOUND: i32 = 0xc00d_36e6u32 as i32;
const BAD_TYPE: i32 = 0xc00d_36bdu32 as i32;
const SHORT: i32 = 0xc00d_36b1u32 as i32;
const NOT_IMPL: i32 = 0x8000_4001u32 as i32;
const MAJOR_TYPE: u128 = 0x8f6af9c9740a11bf4687f8c948eba18e;
const SUBTYPE: u128 = 0xe5352cd729cb4bb7471442e8f7e34c9a;
const USER_DATA: u128 = 0x9de06fb6352551bd40a44c3bb6bc765f;
const MIN_FRAME_RATE: u128 = 0x5e3bebb18bd2729a403fdc1fd2e7558c;
const MAX_FRAME_RATE: u128 = 0xd6c4b28bb8204ebd4a05b4cfe3371d41;
const ALL_INDEPENDENT: u128 = 0x5fb95c99fb4613b7461c5e56c9173739;

#[derive(Clone, PartialEq)]
enum Value {
    U32(u32),
    U64(u64),
    Double(f64),
    Guid(u128),
    String(Vec<u16>),
    Blob(Vec<u8>),
}

impl Value {
    fn kind(&self) -> u16 {
        match self {
            Self::U32(_) => 19,
            Self::U64(_) => 21,
            Self::Double(_) => 5,
            Self::Guid(_) => 72,
            Self::String(_) => 31,
            Self::Blob(_) => 0x1011,
        }
    }
}

#[repr(C)]
pub struct MediaType {
    vtable: *const usize,
    refs: AtomicU32,
    items: Mutex<BTreeMap<u128, Value>>,
}

pub(super) fn vtable() -> &'static [usize; 38] {
    static TABLE: OnceLock<[usize; 38]> = OnceLock::new();
    macro_rules! addresses {
        ($($method:ident),+) => { [$($method as *const () as usize),+] }
    }
    TABLE.get_or_init(|| {
        addresses!(
            query,
            add_ref,
            release,
            get_item,
            get_type,
            compare_item,
            compare,
            get_u32,
            get_u64,
            get_double,
            get_guid,
            string_length,
            get_string,
            allocated_string,
            blob_size,
            get_blob,
            allocated_blob,
            get_unknown,
            set_item,
            delete_item,
            delete_all,
            set_u32,
            set_u64,
            set_double,
            set_guid,
            set_string,
            set_blob,
            set_unknown,
            lock_store,
            unlock_store,
            get_count,
            item_by_index,
            copy_all,
            major_type,
            compressed,
            equal,
            representation,
            free_representation
        )
    })
}

impl MediaType {
    pub(super) fn new(vtable: *const usize) -> Self {
        Self {
            vtable,
            refs: AtomicU32::new(1),
            items: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn release_ref(&self) -> u32 {
        self.refs.fetch_sub(1, Ordering::AcqRel) - 1
    }
}

pub unsafe extern "win64" fn MFCreateMediaType(out: *mut usize) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let ty = Box::new(MediaType::new(vtable().as_ptr()));
    unsafe { out.write_unaligned(Box::into_raw(ty) as usize) };
    0
}

unsafe extern "win64" fn query(this: &MediaType, iid: *const u128, out: *mut usize) -> i32 {
    if iid.is_null() || out.is_null() {
        return POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if !matches!(
        unsafe { iid.read_unaligned() },
        0x46000000000000c00000000000000000
            | 0xe347c2bfda4a3ca144a7c4472cd2d921
            | 0x55c59749ae4c2e8d4109ea3144ae0fa8
    ) {
        return 0x8000_4002u32 as i32;
    }
    add_ref(this);
    unsafe { out.write_unaligned(this as *const MediaType as usize) };
    0
}

pub(super) extern "win64" fn add_ref(this: &MediaType) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn release(this: *mut MediaType) -> u32 {
    let count = unsafe { (*this).release_ref() };
    if count == 0 {
        drop(unsafe { Box::from_raw(this) });
    }
    count
}

unsafe fn read_key(key: *const u128) -> Result<u128, i32> {
    if key.is_null() {
        Err(POINTER)
    } else {
        Ok(unsafe { key.read_unaligned() })
    }
}

unsafe fn value(this: &MediaType, key: *const u128) -> Result<Value, i32> {
    let key = unsafe { read_key(key)? };
    this.items
        .lock()
        .unwrap()
        .get(&key)
        .cloned()
        .ok_or(NOT_FOUND)
}

unsafe fn set(this: &MediaType, key: *const u128, value: Value) -> i32 {
    let key = match unsafe { read_key(key) } {
        Ok(key) => key,
        Err(error) => return error,
    };
    this.items.lock().unwrap().insert(key, value);
    0
}

unsafe fn result<T>(out: *mut T, value: Result<T, i32>) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    match value {
        Ok(value) => {
            unsafe { out.write_unaligned(value) };
            0
        }
        Err(error) => error,
    }
}

macro_rules! typed {
    ($get:ident, $set:ident, $variant:ident, $type:ty) => {
        unsafe extern "win64" fn $get(this: &MediaType, key: *const u128, out: *mut $type) -> i32 {
            let value = unsafe { value(this, key) }.and_then(|value| match value {
                Value::$variant(value) => Ok(value),
                _ => Err(BAD_TYPE),
            });
            unsafe { result(out, value) }
        }
        unsafe extern "win64" fn $set(this: &MediaType, key: *const u128, value: $type) -> i32 {
            unsafe { set(this, key, Value::$variant(value)) }
        }
    };
}
typed!(get_u32, set_u32, U32, u32);
typed!(get_u64, set_u64, U64, u64);
typed!(get_double, set_double, Double, f64);

unsafe extern "win64" fn get_guid(this: &MediaType, key: *const u128, out: *mut u128) -> i32 {
    let value = unsafe { value(this, key) }.and_then(|value| match value {
        Value::Guid(value) => Ok(value),
        _ => Err(BAD_TYPE),
    });
    unsafe { result(out, value) }
}
unsafe extern "win64" fn set_guid(this: &MediaType, key: *const u128, guid: *const u128) -> i32 {
    match unsafe { read_key(guid) } {
        Ok(guid) => unsafe { set(this, key, Value::Guid(guid)) },
        Err(error) => error,
    }
}

unsafe fn units(string: *const u16) -> Result<Vec<u16>, i32> {
    if string.is_null() {
        return Err(POINTER);
    }
    for index in 0..32768 {
        if unsafe { string.add(index).read_unaligned() } == 0 {
            return Ok((0..index)
                .map(|index| unsafe { string.add(index).read_unaligned() })
                .collect());
        }
    }
    Err(INVALID)
}

unsafe extern "win64" fn set_string(this: &MediaType, key: *const u128, string: *const u16) -> i32 {
    match unsafe { units(string) } {
        Ok(string) => unsafe { set(this, key, Value::String(string)) },
        Err(error) => error,
    }
}

unsafe fn blob(data: *const u8, size: u32) -> Result<Vec<u8>, i32> {
    if size == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() {
        return Err(POINTER);
    }
    Ok(unsafe { std::slice::from_raw_parts(data, size as usize) }.to_vec())
}

unsafe extern "win64" fn set_blob(
    this: &MediaType,
    key: *const u128,
    data: *const u8,
    size: u32,
) -> i32 {
    match unsafe { blob(data, size) } {
        Ok(bytes) => unsafe { set(this, key, Value::Blob(bytes)) },
        Err(error) => error,
    }
}

macro_rules! getter {
    ($len:ident, $get:ident, $alloc:ident, $variant:ident, $type:ty, $tail:expr) => {
        unsafe extern "win64" fn $len(this: &MediaType, key: *const u128, out: *mut u32) -> i32 {
            unsafe {
                result(
                    out,
                    value(this, key).and_then(|value| match value {
                        Value::$variant(data) => Ok(data.len() as u32),
                        _ => Err(BAD_TYPE),
                    }),
                )
            }
        }
        unsafe extern "win64" fn $get(
            this: &MediaType,
            key: *const u128,
            out: *mut $type,
            capacity: u32,
            len: *mut u32,
        ) -> i32 {
            let data = match unsafe { value(this, key) } {
                Ok(Value::$variant(data)) => data,
                Ok(_) => return BAD_TYPE,
                Err(error) => return error,
            };
            if out.is_null() {
                return POINTER;
            }
            if (capacity as usize) < data.len() + $tail {
                return SHORT;
            }
            unsafe {
                out.copy_from_nonoverlapping(data.as_ptr(), data.len());
                if $tail != 0 {
                    out.add(data.len()).write_unaligned(0);
                }
                if !len.is_null() {
                    len.write_unaligned(data.len() as u32);
                }
            }
            0
        }
        unsafe extern "win64" fn $alloc(
            this: &MediaType,
            key: *const u128,
            out: *mut usize,
            len: *mut u32,
        ) -> i32 {
            let data = match unsafe { value(this, key) } {
                Ok(Value::$variant(data)) => data,
                Ok(_) => return BAD_TYPE,
                Err(error) => return error,
            };
            if out.is_null() || len.is_null() {
                return POINTER;
            }
            let memory =
                crate::ole::CoTaskMemAlloc((data.len() + $tail).max(1) * size_of::<$type>());
            if memory == 0 {
                return 0x8007_000eu32 as i32;
            }
            unsafe {
                let dest = memory as *mut $type;
                dest.copy_from_nonoverlapping(data.as_ptr(), data.len());
                if $tail != 0 {
                    dest.add(data.len()).write(0);
                }
                out.write_unaligned(memory);
                len.write_unaligned(data.len() as u32);
            }
            0
        }
    };
}
getter!(string_length, get_string, allocated_string, String, u16, 1);
getter!(blob_size, get_blob, allocated_blob, Blob, u8, 0);

#[repr(C)]
struct Variant {
    kind: u16,
    reserved: [u16; 3],
    low: u64,
    high: u64,
}

unsafe fn read_variant(input: *const Variant) -> Result<Value, i32> {
    if input.is_null() {
        return Err(POINTER);
    }
    let input = unsafe { input.read_unaligned() };
    Ok(match input.kind {
        19 => Value::U32(input.low as u32),
        21 => Value::U64(input.low),
        5 => Value::Double(f64::from_bits(input.low)),
        72 => Value::Guid(unsafe { read_key(input.low as *const u128)? }),
        31 => Value::String(unsafe { units(input.low as *const u16)? }),
        0x1011 => Value::Blob(unsafe { blob(input.high as *const u8, input.low as u32)? }),
        _ => return Err(BAD_TYPE),
    })
}

fn allocate<T: Copy>(data: &[T]) -> Result<u64, i32> {
    let ptr = crate::ole::CoTaskMemAlloc(std::mem::size_of_val(data).max(1)) as *mut T;
    if ptr.is_null() {
        return Err(0x8007_000eu32 as i32);
    }
    unsafe { ptr.copy_from_nonoverlapping(data.as_ptr(), data.len()) };
    Ok(ptr as u64)
}

fn variant(value: Value) -> Result<Variant, i32> {
    let kind = value.kind();
    let (low, high) = match value {
        Value::U32(value) => (value.into(), 0),
        Value::U64(value) => (value, 0),
        Value::Double(value) => (value.to_bits(), 0),
        Value::Guid(value) => (allocate(&[value])?, 0),
        Value::String(mut value) => {
            value.push(0);
            (allocate(&value)?, 0)
        }
        Value::Blob(value) => (value.len() as u64, allocate(&value)?),
    };
    Ok(Variant {
        kind,
        reserved: [0; 3],
        low,
        high,
    })
}

unsafe extern "win64" fn get_item(this: &MediaType, key: *const u128, out: *mut Variant) -> i32 {
    let value = unsafe { value(this, key) };
    if out.is_null() {
        return value.err().unwrap_or(0);
    }
    unsafe { result(out, value.and_then(variant)) }
}
unsafe extern "win64" fn get_type(this: &MediaType, key: *const u128, out: *mut u32) -> i32 {
    unsafe { result(out, value(this, key).map(|value| u32::from(value.kind()))) }
}
unsafe extern "win64" fn set_item(this: &MediaType, key: *const u128, item: *const Variant) -> i32 {
    match unsafe { read_variant(item) } {
        Ok(item) => unsafe { set(this, key, item) },
        Err(error) => error,
    }
}
unsafe extern "win64" fn compare_item(
    this: &MediaType,
    key: *const u128,
    item: *const Variant,
    out: *mut i32,
) -> i32 {
    let value = unsafe {
        value(this, key).and_then(|value| read_variant(item).map(|other| i32::from(value == other)))
    };
    unsafe { result(out, value) }
}
unsafe extern "win64" fn delete_item(this: &MediaType, key: *const u128) -> i32 {
    let key = match unsafe { read_key(key) } {
        Ok(key) => key,
        Err(error) => return error,
    };
    this.items.lock().unwrap().remove(&key);
    0
}
extern "win64" fn delete_all(this: &MediaType) -> i32 {
    this.items.lock().unwrap().clear();
    0
}
unsafe extern "win64" fn get_count(this: &MediaType, out: *mut u32) -> i32 {
    unsafe { result(out, Ok(this.items.lock().unwrap().len() as u32)) }
}
unsafe extern "win64" fn item_by_index(
    this: &MediaType,
    index: u32,
    key: *mut u128,
    out: *mut Variant,
) -> i32 {
    if key.is_null() {
        return POINTER;
    }
    let entry = this
        .items
        .lock()
        .unwrap()
        .iter()
        .nth(index as usize)
        .map(|(key, value)| (*key, value.clone()));
    let Some((id, value)) = entry else {
        return INVALID;
    };
    unsafe { key.write_unaligned(id) };
    if out.is_null() {
        0
    } else {
        unsafe { result(out, variant(value)) }
    }
}

unsafe fn our_type<'a>(other: *const MediaType) -> Result<&'a MediaType, i32> {
    if other.is_null() {
        return Err(POINTER);
    }
    let table = unsafe { other.cast::<*const usize>().read_unaligned() };
    if table != vtable().as_ptr() && table != super::sample::vtable().as_ptr() {
        return Err(NOT_IMPL);
    }
    Ok(unsafe { &*other })
}

unsafe extern "win64" fn compare(
    this: &MediaType,
    other: *const MediaType,
    mode: i32,
    out: *mut i32,
) -> i32 {
    let matched = unsafe { our_type(other) }.and_then(|other| {
        let left = this.items.lock().unwrap().clone();
        let right = other.items.lock().unwrap();
        let subset = |a: &BTreeMap<_, _>, b: &BTreeMap<_, _>| {
            a.iter().all(|(key, value)| b.get(key) == Some(value))
        };
        Ok(i32::from(match mode {
            0 => subset(&left, &right),
            1 => subset(&right, &left),
            2 => left == *right,
            3 => left
                .iter()
                .all(|(key, value)| right.get(key).is_none_or(|v| v == value)),
            4 if left.len() <= right.len() => subset(&left, &right),
            4 => subset(&right, &left),
            _ => return Err(INVALID),
        }))
    });
    unsafe { result(out, matched) }
}

unsafe extern "win64" fn copy_all(this: &MediaType, other: *const MediaType) -> i32 {
    let other = match unsafe { our_type(other) } {
        Ok(other) => other,
        Err(error) => return error,
    };
    let values = this.items.lock().unwrap().clone();
    *other.items.lock().unwrap() = values;
    0
}

unsafe extern "win64" fn major_type(this: &MediaType, out: *mut u128) -> i32 {
    unsafe { get_guid(this, &MAJOR_TYPE, out) }
}
unsafe extern "win64" fn compressed(this: &MediaType, out: *mut i32) -> i32 {
    let mut independent = 0;
    let status = unsafe { get_u32(this, &ALL_INDEPENDENT, &mut independent) };
    if status != 0 && status != NOT_FOUND {
        return status;
    }
    unsafe { result(out, Ok(i32::from(independent == 0))) }
}
unsafe extern "win64" fn equal(this: &MediaType, other: *const MediaType, out: *mut u32) -> i32 {
    if out.is_null() {
        return POINTER;
    }
    let other = match unsafe { our_type(other) } {
        Ok(other) => other,
        Err(error) => return error,
    };
    let left = this.items.lock().unwrap().clone();
    let right = other.items.lock().unwrap();
    let mut flags = 0;
    match (left.get(&MAJOR_TYPE), right.get(&MAJOR_TYPE)) {
        (Some(Value::Guid(a)), Some(Value::Guid(b))) => {
            if a == b {
                flags |= 1;
            }
        }
        _ => {
            unsafe { out.write_unaligned(0) };
            return INVALID;
        }
    }
    if left.get(&SUBTYPE) == right.get(&SUBTYPE) {
        flags |= 2;
    }
    let (smaller, larger) = if left.len() <= right.len() {
        (&left, &*right)
    } else {
        (&*right, &left)
    };
    if smaller.iter().all(|(key, value)| {
        matches!(*key, USER_DATA | MIN_FRAME_RATE | MAX_FRAME_RATE)
            || larger.get(key) == Some(value)
    }) {
        flags |= 4;
    }
    if left.get(&USER_DATA) == right.get(&USER_DATA) {
        flags |= 8;
    }
    unsafe { out.write_unaligned(flags) };
    i32::from(flags != 15)
}

extern "win64" fn lock_store(_this: &MediaType) -> i32 {
    NOT_IMPL
}
extern "win64" fn unlock_store(_this: &MediaType) -> i32 {
    NOT_IMPL
}
extern "win64" fn get_unknown(
    _this: &MediaType,
    _key: *const u128,
    _iid: *const u128,
    _out: *mut usize,
) -> i32 {
    NOT_IMPL
}
extern "win64" fn set_unknown(_this: &MediaType, _key: *const u128, _object: usize) -> i32 {
    NOT_IMPL
}
extern "win64" fn representation(_this: &MediaType, _kind: *const u128, _out: *mut usize) -> i32 {
    NOT_IMPL
}
extern "win64" fn free_representation(_this: &MediaType, _kind: *const u128, _data: usize) -> i32 {
    NOT_IMPL
}

#[test]
fn media_type_vtable_stores_attributes_and_copies_them() {
    let mut a = 0;
    let mut b = 0;
    unsafe {
        assert_eq!(MFCreateMediaType(&mut a), 0);
        assert_eq!(MFCreateMediaType(&mut b), 0);
        let aa = &*(a as *const MediaType);
        let bb = &*(b as *const MediaType);
        let guid = 17;
        let set_major: unsafe extern "win64" fn(&MediaType, *const u128, *const u128) -> i32 =
            std::mem::transmute(aa.vtable.add(24).read());
        assert_eq!(set_major(aa, &MAJOR_TYPE, &guid), 0);
        assert_eq!(set_u32(aa, &ALL_INDEPENDENT, 1), 0);
        assert_eq!(set_u32(bb, &99, 123), 0);
        assert_eq!(copy_all(aa, bb), 0);
        assert_eq!(get_u32(bb, &99, &mut 0), NOT_FOUND);
        let mut out = 0;
        assert_eq!(major_type(bb, &mut out), 0);
        assert_eq!(out, guid);
        let mut flags = 0;
        assert_eq!(equal(aa, bb, &mut flags), 0);
        assert_eq!(flags, 15);
        assert_eq!(release(a as *mut MediaType), 0);
        assert_eq!(release(b as *mut MediaType), 0);
    }
}
