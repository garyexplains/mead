//! Process-local Win32 atom table.

use std::{collections::HashMap, sync::{LazyLock, Mutex}};

const FIRST_STRING_ATOM: u16 = 0xc000;

#[derive(Default)]
struct AtomTable {
    names: HashMap<Vec<u16>, (u16, usize)>,
    slots: Vec<Option<Vec<u16>>>,
    free: Vec<u16>,
}

static ATOMS: LazyLock<Mutex<AtomTable>> = LazyLock::new(Default::default);

enum AtomName {
    Integer(u16),
    String(Vec<u16>),
}

unsafe fn atom_name(name: *const u16) -> Result<AtomName, u32> {
    let validate_integer = |value| {
        if (1..FIRST_STRING_ATOM).contains(&value) {
            Ok(AtomName::Integer(value))
        } else {
            Err(87)
        }
    };
    if name as usize <= u16::MAX as usize {
        return validate_integer(name as u16);
    }
    let units: Vec<_> = (0..256)
        .map(|index| unsafe { name.add(index).read_unaligned() })
        .take_while(|&unit| unit != 0)
        .collect();
    if units.is_empty() {
        return Err(123); // ERROR_INVALID_NAME
    }
    if units.len() == 256 {
        return Err(87);
    }
    if let Some(digits) = units.strip_prefix(&[u16::from(b'#')]).filter(|digits| {
        !digits.is_empty() && digits.iter().all(|digit| (48..=57).contains(digit))
    }) {
        let value = digits.iter().try_fold(0u16, |value, &digit| {
            value.checked_mul(10)?.checked_add(digit - 48)
        }).ok_or(87u32)?;
        return validate_integer(value);
    }
    Ok(AtomName::String(units.into_iter().map(super::ordinal_uppercase_unit).collect()))
}

fn lookup_atom(name: *const u16, add: bool) -> Result<u16, u32> {
    let key = match unsafe { atom_name(name) }? {
        AtomName::Integer(atom) => return Ok(atom),
        AtomName::String(key) => key,
    };
    let mut table = ATOMS.lock().unwrap();
    if let Some((atom, references)) = table.names.get_mut(&key) {
        if add {
            *references += 1;
        }
        return Ok(*atom);
    }
    if !add {
        return Err(2);
    }
    let atom = if let Some(atom) = table.free.pop() {
        table.slots[usize::from(atom - FIRST_STRING_ATOM)] = Some(key.clone());
        atom
    } else {
        let atom = u16::try_from(usize::from(FIRST_STRING_ATOM) + table.slots.len()).map_err(|_| 8u32)?;
        table.slots.push(Some(key.clone()));
        atom
    };
    table.names.insert(key, (atom, 1));
    Ok(atom)
}

fn resolve_atom(name: *const u16, add: bool) -> u16 {
    lookup_atom(name, add).unwrap_or_else(|error| {
        mead_rt::set_guest_last_error(error);
        0
    })
}

pub unsafe extern "win64" fn AddAtomW(name: *const u16) -> u16 {
    resolve_atom(name, true)
}

pub unsafe extern "win64" fn FindAtomW(name: *const u16) -> u16 {
    resolve_atom(name, false)
}

pub extern "win64" fn DeleteAtom(atom: u16) -> u16 {
    if (1..FIRST_STRING_ATOM).contains(&atom) {
        return 0;
    }
    let mut table = ATOMS.lock().unwrap();
    let index = atom.checked_sub(FIRST_STRING_ATOM).map(usize::from);
    if let Some((index, key)) = index.and_then(|index| Some((index, table.slots.get(index)?.clone()?))) {
        let (_, references) = table.names.get_mut(&key).unwrap();
        *references -= 1;
        if *references == 0 {
            table.names.remove(&key);
            table.slots[index] = None;
            table.free.push(atom);
        }
        0
    } else {
        mead_rt::set_guest_last_error(6);
        atom
    }
}

#[test]
fn local_atoms_preserve_references_and_distinguish_integer_names() {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let name = wide("Mead átóm");
    let other_case = wide("MEAD ÁTÓM");
    unsafe {
        let atom = AddAtomW(name.as_ptr());
        assert!(atom >= FIRST_STRING_ATOM);
        assert_eq!(AddAtomW(other_case.as_ptr()), atom);
        assert_eq!(DeleteAtom(atom), 0);
        assert_eq!(FindAtomW(other_case.as_ptr()), atom);
        assert_eq!(DeleteAtom(atom), 0);
        assert_eq!(FindAtomW(name.as_ptr()), 0);
        assert_eq!(AddAtomW(wide("#123").as_ptr()), 123);
        assert_eq!(DeleteAtom(123), 0);
        assert_eq!(FindAtomW(wide("#123").as_ptr()), 123);
    }
}
