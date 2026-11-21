//! Process-local atom references for window properties.
use std::sync::Mutex;

static ATOMS: Mutex<Vec<Option<(String, usize)>>> = Mutex::new(Vec::new());

pub unsafe fn add_or_find(address: u32, add: bool) -> u32 {
    if address < 0xc000 {
        return address;
    }
    let Some(name) = (unsafe { mead_rt::wide_to_string(address as *const u16) }) else {
        return 0;
    };
    if let Some(number) = name.strip_prefix('#').and_then(|n| n.parse::<u32>().ok()) {
        return if number < 0xc000 { number } else { 0 };
    }
    if name.is_empty() || name.encode_utf16().count() > 255 {
        mead_rt::set_guest_last_error(87);
        return 0;
    }
    let name = name.to_lowercase();
    let mut atoms = ATOMS.lock().unwrap();
    if let Some((index, (_, count))) = atoms.iter_mut().enumerate().find_map(|(index, entry)| {
        entry
            .as_mut()
            .filter(|(key, _)| *key == name)
            .map(|entry| (index, entry))
    }) {
        *count += usize::from(add);
        return 0xc000 + index as u32;
    }
    if !add {
        return 0;
    }
    let index = atoms
        .iter()
        .position(Option::is_none)
        .unwrap_or(atoms.len());
    if index == 0x4000 {
        mead_rt::set_guest_last_error(8);
        return 0;
    }
    if index == atoms.len() {
        atoms.push(None);
    }
    atoms[index] = Some((name, 1));
    0xc000 + index as u32
}

pub fn delete(atom: u32) -> u32 {
    if atom < 0xc000 {
        return 0;
    }
    let mut atoms = ATOMS.lock().unwrap();
    if let Some(entry) = atoms.get_mut((atom - 0xc000) as usize) {
        if let Some((_, refs)) = entry {
            *refs -= 1;
            if *refs == 0 {
                *entry = None;
            }
            return 0;
        }
    }
    mead_rt::set_guest_last_error(6);
    atom
}
