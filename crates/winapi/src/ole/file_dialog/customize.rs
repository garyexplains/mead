use super::{
    FAIL, INVALID, customize_add_ref, customize_owner, customize_query, customize_release, dialog,
    write_text,
};
use std::{collections::BTreeMap, sync::LazyLock};

const ENABLED_VISIBLE: u32 = 3;

#[derive(Default)]
pub(super) struct Controls {
    entries: BTreeMap<u32, Control>,
    group: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    DropDown,
    Menu,
    Button,
    Combo,
    Radio,
    Check,
    Edit,
    Separator,
    Text,
    Group,
}

struct Control {
    kind: Kind,
    label: String,
    state: u32,
    checked: bool,
    selected: Option<u32>,
    items: BTreeMap<u32, Item>,
    group: Option<u32>,
    prominent: bool,
}

struct Item {
    label: String,
    state: u32,
}

impl Kind {
    fn has_items(self) -> bool {
        matches!(
            self,
            Self::DropDown | Self::Menu | Self::Combo | Self::Radio
        )
    }

    fn has_selection(self) -> bool {
        matches!(self, Self::DropDown | Self::Combo | Self::Radio)
    }
}

unsafe fn controls(this: usize) -> &'static mut Controls {
    &mut unsafe { dialog(customize_owner(this)) }.controls
}

unsafe fn with_control(this: usize, id: u32, action: impl FnOnce(&mut Control) -> i32) -> i32 {
    unsafe { controls(this) }
        .entries
        .get_mut(&id)
        .map_or(INVALID, action)
}

unsafe fn with_item(
    this: usize,
    control: u32,
    item: u32,
    action: impl FnOnce(&mut Item) -> i32,
) -> i32 {
    unsafe {
        with_control(this, control, |control| {
            control.items.get_mut(&item).map_or(INVALID, action)
        })
    }
}

unsafe fn add(this: usize, id: u32, kind: Kind, label: String, checked: bool) -> i32 {
    use std::collections::btree_map::Entry;
    let controls = unsafe { controls(this) };
    if kind == Kind::DropDown
        && controls
            .entries
            .values()
            .any(|control| control.kind == kind)
    {
        return INVALID;
    }
    let Entry::Vacant(entry) = controls.entries.entry(id) else {
        return INVALID;
    };
    entry.insert(Control {
        kind,
        label,
        checked,
        state: ENABLED_VISIBLE,
        selected: None,
        items: BTreeMap::new(),
        group: controls.group,
        prominent: false,
    });
    0
}

macro_rules! plain_control {
    ($name:ident, $kind:ident) => {
        unsafe extern "win64" fn $name(this: usize, id: u32) -> i32 {
            unsafe { add(this, id, Kind::$kind, String::new(), false) }
        }
    };
}

macro_rules! labeled_control {
    ($name:ident, $kind:ident) => {
        unsafe extern "win64" fn $name(this: usize, id: u32, label: *const u16) -> i32 {
            let Some(label) = (unsafe { mead_rt::wide_to_string(label) }) else {
                return INVALID;
            };
            unsafe { add(this, id, Kind::$kind, label, false) }
        }
    };
}

plain_control!(enable_dropdown, DropDown);
plain_control!(add_combo, Combo);
plain_control!(add_radio, Radio);
plain_control!(add_separator, Separator);
labeled_control!(add_menu, Menu);
labeled_control!(add_button, Button);
labeled_control!(add_edit, Edit);
labeled_control!(add_text, Text);
labeled_control!(add_group, Group);

unsafe extern "win64" fn add_check(this: usize, id: u32, label: *const u16, checked: i32) -> i32 {
    let Some(label) = (unsafe { mead_rt::wide_to_string(label) }) else {
        return INVALID;
    };
    unsafe { add(this, id, Kind::Check, label, checked != 0) }
}

unsafe fn set_label(this: usize, id: u32, label: *const u16, edit: bool) -> i32 {
    let Some(label) = (unsafe { mead_rt::wide_to_string(label) }) else {
        return INVALID;
    };
    unsafe {
        with_control(this, id, |control| {
            if (control.kind == Kind::Edit) != edit {
                return INVALID;
            }
            control.label = label;
            0
        })
    }
}

unsafe extern "win64" fn set_control_label(this: usize, id: u32, label: *const u16) -> i32 {
    unsafe { set_label(this, id, label, false) }
}

unsafe extern "win64" fn get_control_state(this: usize, id: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe {
        with_control(this, id, |control| {
            out.write_unaligned(control.state);
            0
        })
    }
}

unsafe extern "win64" fn set_control_state(this: usize, id: u32, state: u32) -> i32 {
    unsafe {
        with_control(this, id, |control| {
            control.state = state;
            0
        })
    }
}

unsafe extern "win64" fn get_edit(this: usize, id: u32, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    unsafe {
        with_control(this, id, |control| {
            if control.kind != Kind::Edit {
                return INVALID;
            }
            write_text(&control.label, out)
        })
    }
}

unsafe extern "win64" fn set_edit(this: usize, id: u32, text: *const u16) -> i32 {
    unsafe { set_label(this, id, text, true) }
}

unsafe extern "win64" fn get_check(this: usize, id: u32, out: *mut i32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe {
        with_control(this, id, |control| {
            if control.kind != Kind::Check {
                return INVALID;
            }
            out.write_unaligned(i32::from(control.checked));
            0
        })
    }
}

unsafe extern "win64" fn set_check(this: usize, id: u32, checked: i32) -> i32 {
    unsafe {
        with_control(this, id, |control| {
            if control.kind != Kind::Check {
                return INVALID;
            }
            control.checked = checked != 0;
            0
        })
    }
}

unsafe extern "win64" fn add_item(this: usize, id: u32, item: u32, label: *const u16) -> i32 {
    let Some(label) = (unsafe { mead_rt::wide_to_string(label) }) else {
        return INVALID;
    };
    unsafe {
        with_control(this, id, |control| {
            use std::collections::btree_map::Entry;
            if !control.kind.has_items() {
                return INVALID;
            }
            let Entry::Vacant(entry) = control.items.entry(item) else {
                return INVALID;
            };
            entry.insert(Item {
                label,
                state: ENABLED_VISIBLE,
            });
            0
        })
    }
}

unsafe extern "win64" fn remove_item(this: usize, id: u32, item: u32) -> i32 {
    unsafe {
        with_control(this, id, |control| {
            if control.items.remove(&item).is_none() {
                return INVALID;
            }
            if control.selected == Some(item) {
                control.selected = None;
            }
            0
        })
    }
}

unsafe extern "win64" fn clear_items(this: usize, id: u32) -> i32 {
    unsafe {
        with_control(this, id, |control| {
            if !control.kind.has_items() {
                return INVALID;
            }
            control.items.clear();
            control.selected = None;
            0
        })
    }
}

unsafe extern "win64" fn get_item_state(this: usize, id: u32, item: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe {
        with_item(this, id, item, |item| {
            out.write_unaligned(item.state);
            0
        })
    }
}

unsafe extern "win64" fn set_item_state(this: usize, id: u32, item: u32, state: u32) -> i32 {
    unsafe {
        with_item(this, id, item, |item| {
            item.state = state;
            0
        })
    }
}

unsafe extern "win64" fn get_selected(this: usize, id: u32, out: *mut u32) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe {
        with_control(this, id, |control| {
            if !control.kind.has_selection() {
                return INVALID;
            }
            let Some(item) = control.selected else {
                return FAIL;
            };
            out.write_unaligned(item);
            0
        })
    }
}

unsafe extern "win64" fn set_selected(this: usize, id: u32, item: u32) -> i32 {
    unsafe {
        with_control(this, id, |control| {
            if !matches!(control.kind, Kind::Combo | Kind::Radio)
                || !control.items.contains_key(&item)
            {
                return INVALID;
            }
            control.selected = Some(item);
            0
        })
    }
}

unsafe extern "win64" fn start_group(this: usize, id: u32, label: *const u16) -> i32 {
    if unsafe { controls(this) }.group.is_some() {
        return INVALID;
    }
    let status = unsafe { add_group(this, id, label) };
    if status == 0 {
        unsafe { controls(this) }.group = Some(id);
    }
    status
}

unsafe extern "win64" fn end_group(this: usize) -> i32 {
    unsafe { controls(this) }.group = None;
    0
}

unsafe extern "win64" fn make_prominent(this: usize, id: u32) -> i32 {
    let entries = &mut unsafe { controls(this) }.entries;
    let Some(control) = entries.get(&id) else {
        return INVALID;
    };
    let eligible = |kind| matches!(kind, Kind::Check | Kind::Button | Kind::Combo | Kind::Menu);
    let eligible = if control.kind == Kind::Group {
        let mut children = entries.values().filter(|control| control.group == Some(id));
        children.next().is_some_and(|child| eligible(child.kind)) && children.next().is_none()
    } else {
        eligible(control.kind)
    };
    if !eligible
        || entries
            .iter()
            .any(|(&other, control)| other != id && control.prominent)
    {
        return INVALID;
    }
    entries.get_mut(&id).unwrap().prominent = true;
    0
}

unsafe extern "win64" fn set_item_text(this: usize, id: u32, item: u32, label: *const u16) -> i32 {
    let Some(label) = (unsafe { mead_rt::wide_to_string(label) }) else {
        return INVALID;
    };
    unsafe {
        with_item(this, id, item, |item| {
            item.label = label;
            0
        })
    }
}

pub(super) static TABLE: LazyLock<[usize; 30]> = LazyLock::new(|| {
    [
        customize_query as *const (),
        customize_add_ref as *const (),
        customize_release as *const (),
        enable_dropdown as *const (),
        add_menu as *const (),
        add_button as *const (),
        add_combo as *const (),
        add_radio as *const (),
        add_check as *const (),
        add_edit as *const (),
        add_separator as *const (),
        add_text as *const (),
        set_control_label as *const (),
        get_control_state as *const (),
        set_control_state as *const (),
        get_edit as *const (),
        set_edit as *const (),
        get_check as *const (),
        set_check as *const (),
        add_item as *const (),
        remove_item as *const (),
        clear_items as *const (),
        get_item_state as *const (),
        set_item_state as *const (),
        get_selected as *const (),
        set_selected as *const (),
        start_group as *const (),
        end_group as *const (),
        make_prominent as *const (),
        set_item_text as *const (),
    ]
    .map(|method| method as usize)
});

#[cfg(test)]
#[test]
fn custom_control_values_round_trip_through_com_slots() {
    use super::{Dialog, Kind as ObjectKind, object, query, release};
    let picker = object(ObjectKind::Dialog(Dialog::default()));
    let iid = 0x3470a31b9fa68c9c4975163fe6fdd21au128.to_le_bytes();
    let initial: Vec<_> = "Initial".encode_utf16().chain([0]).collect();
    let edited: Vec<_> = "Edited".encode_utf16().chain([0]).collect();
    unsafe {
        let mut custom = 0;
        assert_eq!(query(picker, iid.as_ptr(), &mut custom), 0);
        let table = *(custom as *const *const usize);
        let add_edit: unsafe extern "win64" fn(usize, u32, *const u16) -> i32 =
            std::mem::transmute(*table.add(9));
        let get_edit: unsafe extern "win64" fn(usize, u32, *mut usize) -> i32 =
            std::mem::transmute(*table.add(15));
        let set_edit: unsafe extern "win64" fn(usize, u32, *const u16) -> i32 =
            std::mem::transmute(*table.add(16));
        let add_combo: unsafe extern "win64" fn(usize, u32) -> i32 =
            std::mem::transmute(*table.add(6));
        let add_item: unsafe extern "win64" fn(usize, u32, u32, *const u16) -> i32 =
            std::mem::transmute(*table.add(19));
        let remove_item: unsafe extern "win64" fn(usize, u32, u32) -> i32 =
            std::mem::transmute(*table.add(20));
        let get_selected: unsafe extern "win64" fn(usize, u32, *mut u32) -> i32 =
            std::mem::transmute(*table.add(24));
        let set_selected: unsafe extern "win64" fn(usize, u32, u32) -> i32 =
            std::mem::transmute(*table.add(25));
        assert_eq!(add_edit(custom, 10, initial.as_ptr()), 0);
        assert_eq!(add_combo(custom, 10), INVALID);
        assert_eq!(set_edit(custom, 10, edited.as_ptr()), 0);
        let mut text = 0;
        assert_eq!(get_edit(custom, 10, &mut text), 0);
        assert_eq!(
            mead_rt::wide_to_string(text as *const u16).as_deref(),
            Some("Edited")
        );
        crate::ole::CoTaskMemFree(text as *mut u8);
        assert_eq!(add_combo(custom, 20), 0);
        assert_eq!(add_item(custom, 20, 21, initial.as_ptr()), 0);
        assert_eq!(set_selected(custom, 20, 21), 0);
        let mut selected = 0;
        assert_eq!(get_selected(custom, 20, &mut selected), 0);
        assert_eq!(selected, 21);
        assert_eq!(remove_item(custom, 20, 21), 0);
        assert_eq!(get_selected(custom, 20, &mut selected), FAIL);
        assert_eq!(customize_release(custom), 1);
        assert_eq!(release(picker), 0);
    }
}
