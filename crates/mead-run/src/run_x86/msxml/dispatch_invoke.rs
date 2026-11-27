//! PE32 Automation calls over the native MSXML adapter.

use super::automation_value::Value;
use super::{
    ATTRIBUTE_END, CHARACTER_START, CollectionItems, DECLARATION_START, DOC_END, DOCTYPE_START,
    ELEMENT_END, ENUM_END, IMPORT_NODE, INVALID, Kind, LIST_END, MAP_END, PI_START, Runtime, call, guid, put,
    release, VALIDATE_DOCUMENT, VALIDATE_NODE,
};
use crate::run_x86::low_allocate;
use std::sync::Arc;

const METHOD: u32 = 1;
const GET: u32 = 2;
const PUT: u32 = 4;
const PUT_REF: u32 = 8;
const VOID: u16 = 0;
const LONG: u16 = 3;
const STRING: u16 = 8;
const OBJECT: u16 = 9;
const BOOLEAN: u16 = 11;
const UNKNOWN: u16 = 13;
const VARIANT: u16 = u16::MAX;
const MEMBER_NOT_FOUND: u32 = 0x8002_0003;

type Signature = (usize, &'static [u16], u16);

fn signature(kind: &Kind, id: i32, flags: u32) -> Option<Signature> {
    let get = flags & GET != 0;
    let method = flags & METHOD != 0;
    let put = flags & PUT != 0;
    let object_put = flags & PUT_REF != 0;
    let member: Signature = match kind {
        Kind::Document { settings, .. } => match id {
            201 if get => (77, &[], VARIANT),
            201 if object_put => (78, &[VARIANT], VOID),
            202 if method => (VALIDATE_DOCUMENT, &[], OBJECT),
            207 if method && settings.version6 => (VALIDATE_NODE, &[OBJECT], OBJECT),
            208 if method && settings.version6 => (IMPORT_NODE, &[OBJECT, BOOLEAN], OBJECT),
            38..=40 if get => ((id + 5) as usize, &[], OBJECT),
            40 if object_put => (46, &[OBJECT], VOID),
            41 if method => (47, &[STRING], OBJECT),
            42 if method => (48, &[], OBJECT),
            43..=45 if method => ((id + 6) as usize, &[STRING], OBJECT),
            46 if method => (52, &[STRING, STRING], OBJECT),
            47 if method => (53, &[STRING], OBJECT),
            49 if method => (54, &[STRING], OBJECT),
            50 if method => (55, &[STRING], OBJECT),
            54 if method => (56, &[VARIANT, STRING, STRING], OBJECT),
            56 if method => (57, &[STRING], OBJECT),
            58 if method => (58, &[VARIANT], BOOLEAN),
            -525 if get => (59, &[], LONG),
            59 if get => (60, &[], OBJECT),
            60 if get => (61, &[], STRING),
            61 if get => (62, &[], BOOLEAN),
            61 if put => (63, &[BOOLEAN], VOID),
            62 if method => (64, &[], VOID),
            63 if method => (65, &[STRING], BOOLEAN),
            64 if method => (66, &[VARIANT], VOID),
            65..=67 if get => ((67 + (id - 65) * 2) as usize, &[], BOOLEAN),
            65..=67 if put => ((68 + (id - 65) * 2) as usize, &[BOOLEAN], VOID),
            203 if method => (80, &[STRING, VARIANT], VOID),
            204 if method => (81, &[STRING], VARIANT),
            _ => return node_signature(id, flags),
        },
        Kind::Node(model, index) => {
            let kind = model.nodes.read().unwrap()[*index].kind;
            match (kind, id) {
                (1, 97) if get => (DOC_END, &[], STRING),
                (1, 99) if method => (83, &[STRING], VARIANT),
                (1, 100) if method => (84, &[STRING, VARIANT], VOID),
                (1, 101) if method => (85, &[STRING], VOID),
                (1, 102) if method => (86, &[STRING], OBJECT),
                (1, 103 | 104) if method => ((id - 16) as usize, &[OBJECT], OBJECT),
                (1, 105) if method => (89, &[STRING], OBJECT),
                (1, 106) if method => (90, &[], VOID),
                (2, 118) if get => (ELEMENT_END, &[], STRING),
                (2, 120) if get => (92, &[], VARIANT),
                (2, 120) if put || object_put => (93, &[VARIANT], VOID),
                (3 | 4 | 8, 109) if get => (CHARACTER_START, &[], STRING),
                (3 | 4 | 8, 109) if put => (CHARACTER_START + 1, &[STRING], VOID),
                (3 | 4 | 8, 110) if get => (CHARACTER_START + 2, &[], LONG),
                (3 | 4 | 8, 111) if method => (CHARACTER_START + 3, &[LONG, LONG], STRING),
                (3 | 4 | 8, 112) if method => (CHARACTER_START + 4, &[STRING], VOID),
                (3 | 4 | 8, 113) if method => (CHARACTER_START + 5, &[LONG, STRING], VOID),
                (3 | 4 | 8, 114) if method => (CHARACTER_START + 6, &[LONG, LONG], VOID),
                (3 | 4 | 8, 115) if method => (CHARACTER_START + 7, &[LONG, LONG, STRING], VOID),
                (3 | 4, 123) if method => (CHARACTER_START + 8, &[LONG], OBJECT),
                (7, 127) if get => (PI_START, &[], STRING),
                (7, 128) if get => (PI_START + 1, &[], STRING),
                (7, 128) if put => (PI_START + 2, &[STRING], VOID),
                (10, 131) if get => (DOCTYPE_START, &[], STRING),
                (10, 132 | 133) if get => (DOCTYPE_START + (id - 131) as usize, &[], OBJECT),
                (6, 140 | 141) if get => (DECLARATION_START + (id - 140) as usize, &[], VARIANT),
                (6, 142) if get => (DECLARATION_START + 2, &[], STRING),
                (12, 136 | 137) if get => (DECLARATION_START + (id - 136) as usize, &[], VARIANT),
                _ => return node_signature(id, flags),
            }
        }
        Kind::Collection(_, items, _) => match items {
            CollectionItems::List(_) | CollectionItems::Children(_) => match id {
                0 if get || method => (ATTRIBUTE_END, &[LONG], OBJECT),
                74 if get => (ATTRIBUTE_END + 1, &[], LONG),
                76 if method => (ATTRIBUTE_END + 2, &[], OBJECT),
                77 if method => (ATTRIBUTE_END + 3, &[], VOID),
                -4 if get => (ATTRIBUTE_END + 4, &[], UNKNOWN),
                _ => return None,
            },
            CollectionItems::Attributes(_) | CollectionItems::DeclarationMap(_) => match id {
                83 if method => (LIST_END, &[STRING], OBJECT),
                84 if method => (LIST_END + 1, &[OBJECT], OBJECT),
                85 if method => (LIST_END + 2, &[STRING], OBJECT),
                0 if get || method => (LIST_END + 3, &[LONG], OBJECT),
                74 if get => (LIST_END + 4, &[], LONG),
                87 | 88 if method => (LIST_END + (id - 82) as usize, &[STRING, STRING], OBJECT),
                89 if method => (LIST_END + 7, &[], OBJECT),
                90 if method => (LIST_END + 8, &[], VOID),
                -4 if get => (LIST_END + 9, &[], UNKNOWN),
                _ => return None,
            },
        },
        Kind::Error(_) if get => match id {
            0 => (MAP_END, &[], LONG),
            178..=180 => (MAP_END + (id - 177) as usize, &[], STRING),
            181..=183 => (MAP_END + (id - 177) as usize, &[], LONG),
            _ => return None,
        },
        Kind::Implementation if id == 145 && method => (ENUM_END, &[STRING, STRING], BOOLEAN),
        _ => return None,
    };
    Some(member)
}

fn node_signature(id: i32, flags: u32) -> Option<Signature> {
    let get = flags & GET != 0;
    let method = flags & METHOD != 0;
    let put = flags & PUT != 0;
    Some(match id {
        2 if get => (7, &[], STRING),
        3 if get => (8, &[], VARIANT),
        3 if put => (9, &[VARIANT], VOID),
        4 if get => (10, &[], LONG),
        6..=12 if get => ((id + 5) as usize, &[], OBJECT),
        13 if method => (18, &[OBJECT, VARIANT], OBJECT),
        14 if method => (19, &[OBJECT, OBJECT], OBJECT),
        16 if method => (21, &[OBJECT], OBJECT),
        15 if method => (20, &[OBJECT], OBJECT),
        17 if method => (22, &[], BOOLEAN),
        18 if get => (23, &[], OBJECT),
        19 if method => (24, &[BOOLEAN], OBJECT),
        21 if get => (25, &[], STRING),
        22 if get => (28, &[], BOOLEAN),
        23 if get => (29, &[], OBJECT),
        24 if get => (26, &[], STRING),
        24 if put => (27, &[STRING], VOID),
        26 if get => (32, &[], VARIANT),
        26 if put => (33, &[STRING], VOID),
        25 if get => (30, &[], VARIANT),
        25 if put => (31, &[VARIANT], VOID),
        27 if get => (34, &[], STRING),
        29 | 30 if method => ((id + 7) as usize, &[STRING], OBJECT),
        31 if get => (38, &[], BOOLEAN),
        32..=34 if get => ((id + 7) as usize, &[], STRING),
        _ => return None,
    })
}

struct TemporaryStrings<'a> {
    runtime: &'a Runtime,
    allocations: Vec<u32>,
}

impl TemporaryStrings<'_> {
    fn allocate(&mut self, value: &str) -> Result<u32, u32> {
        let utf16: Vec<_> = value.encode_utf16().collect();
        let pointer =
            unsafe { super::allocate_bstr(&self.runtime.allocations, 0, utf16.len() as u32) };
        if pointer == 0 {
            return Err(0x8007_000e);
        }
        self.allocations.push(pointer - 4);
        unsafe { std::ptr::copy_nonoverlapping(utf16.as_ptr(), pointer as *mut u16, utf16.len()) };
        Ok(pointer)
    }
}

impl Drop for TemporaryStrings<'_> {
    fn drop(&mut self) {
        let mut allocations = self.runtime.allocations.lock().unwrap();
        for address in self.allocations.drain(..) {
            allocations.remove(&address);
        }
    }
}

fn scalar_argument(
    value: [u32; 4],
    expected: u16,
    strings: &mut TemporaryStrings<'_>,
) -> Result<u32, u32> {
    let value = Value::read(value)?;
    match (expected, value.kind) {
        (expected, kind) if expected == kind => Ok(value.data as u32),
        (OBJECT, UNKNOWN) => Ok(value.data as u32),
        (LONG, _) => value.long(),
        (BOOLEAN, _) => value.boolean(),
        (STRING, _) => strings.allocate(&value.string()?),
        _ => Err(0x8002_0005),
    }
}

fn argument_order(
    count: usize,
    named: impl Iterator<Item = i32>,
    property_put: bool,
) -> Result<Vec<usize>, usize> {
    const PROPERTY_VALUE: i32 = -3;
    let mut order = vec![None; count];
    let mut positional_start = 0;
    let mut has_property_value = false;
    for (input_index, id) in named.enumerate() {
        let parameter = if property_put && id == PROPERTY_VALUE {
            has_property_value = true;
            count.checked_sub(1)
        } else {
            usize::try_from(id).ok()
        };
        let Some(slot) = parameter.and_then(|index| order.get_mut(index)) else {
            return Err(input_index);
        };
        if slot.replace(input_index).is_some() {
            return Err(input_index);
        }
        positional_start = input_index + 1;
    }
    if property_put && !has_property_value {
        return Err(0);
    }
    for (slot, input_index) in order
        .iter_mut()
        .rev()
        .filter(|slot| slot.is_none())
        .zip(positional_start..count)
    {
        *slot = Some(input_index);
    }
    Ok(order.into_iter().map(Option::unwrap).collect())
}

pub(super) fn invoke(runtime: &Arc<Runtime>, args: &[u32]) -> Result<u32, u32> {
    let [
        this,
        id,
        iid,
        _,
        flags,
        parameters,
        result,
        _,
        argument_error,
    ] = args[..9].try_into().unwrap();
    if iid == 0 || parameters == 0 {
        return Err(INVALID);
    }
    if guid(iid) != 0 {
        return Err(0x8002_0001); // DISP_E_UNKNOWNINTERFACE
    }
    let (slot, types, output) = {
        let objects = runtime.xml_objects.lock().unwrap();
        let object = objects.get(&this).ok_or(super::POINTER)?;
        signature(&object.kind, id as i32, flags).ok_or(MEMBER_NOT_FOUND)?
    };
    let [values, names, count, named] = unsafe { (parameters as *const [u32; 4]).read_unaligned() };
    if count != types.len() as u32 {
        return Err(0x8002_000e); // DISP_E_BADPARAMCOUNT
    }
    if count != 0 && values == 0 {
        return Err(INVALID);
    }
    if named > count || (named != 0 && names == 0) {
        return Err(INVALID);
    }
    let names_end = names.checked_add(named * 4).ok_or(INVALID)?;
    let named_ids = (names..names_end)
        .step_by(4)
        .map(|address| unsafe { (address as *const i32).read_unaligned() });
    let order =
        argument_order(types.len(), named_ids, flags & (PUT | PUT_REF) != 0).map_err(|index| {
            if argument_error != 0 {
                let _ = put(argument_error, index as u32);
            }
            0x8002_0004u32 // DISP_E_PARAMNOTFOUND
        })?;
    let mut strings = TemporaryStrings {
        runtime,
        allocations: Vec::new(),
    };
    let mut arguments = vec![this];
    for (&expected, input_index) in types.iter().zip(order) {
        let address = values.checked_add(input_index as u32 * 16).ok_or(INVALID)?;
        let value = unsafe { (address as *const [u32; 4]).read_unaligned() };
        if expected == VARIANT {
            arguments.extend(value);
        } else {
            let value = scalar_argument(value, expected, &mut strings).map_err(|status| {
                if argument_error != 0 && status == 0x8002_0005 {
                    let _ = put(argument_error, input_index as u32);
                }
                status
            })?;
            arguments.push(value);
        }
    }
    if result != 0 {
        put(result, [0u32; 4])?;
    }
    if output == VOID {
        return Ok(call(runtime, slot, &arguments));
    }
    let scratch = low_allocate(&runtime.allocations, 16);
    if scratch == 0 {
        return Err(0x8007_000e);
    }
    arguments.push(scratch);
    let status = call(runtime, slot, &arguments);
    let mut value = unsafe { (scratch as *const [u32; 4]).read_unaligned() };
    runtime.allocations.lock().unwrap().remove(&scratch);
    if output != VARIANT {
        value = [u32::from(output), 0, value[0], 0];
    }
    if result != 0 && (status as i32) >= 0 {
        put(result, value)?;
    } else if value[2] != 0 {
        match value[0] as u16 {
            STRING => {
                runtime
                    .allocations
                    .lock()
                    .unwrap()
                    .remove(&value[2].wrapping_sub(4));
            }
            0x2011 => {
                unsafe { crate::run_x86::safearray::destroy(&runtime.allocations, value[2]) };
            }
            OBJECT | UNKNOWN => {
                let mut objects = runtime.xml_objects.lock().unwrap();
                release(&mut objects, value[2]);
            }
            _ => {}
        }
    }
    Ok(status)
}

#[test]
fn named_and_positional_automation_arguments_keep_original_indices() {
    assert_eq!(argument_order(3, [1].into_iter(), false), Ok(vec![2, 0, 1]));
    assert_eq!(
        argument_order(3, [1, 0].into_iter(), false),
        Ok(vec![1, 0, 2])
    );
    assert_eq!(argument_order(2, [-3].into_iter(), true), Ok(vec![1, 0]));
    assert_eq!(argument_order(2, [0, 0].into_iter(), false), Err(1));
    assert_eq!(argument_order(2, [2].into_iter(), false), Err(0));
    assert_eq!(argument_order(1, [0].into_iter(), true), Err(0));
}
