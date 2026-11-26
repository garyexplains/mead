//! Native button prompts for Win64 TaskDialogIndirect.
use std::ptr;

const INVALID: i32 = 0x8007_0057u32 as i32;
const ABORTED: i32 = 0x8000_4004u32 as i32;

#[repr(C, packed)]
struct Button {
    id: i32,
    label: *const u16,
}

#[repr(C, packed)]
struct Config {
    size: u32,
    parent: usize,
    instance: usize,
    flags: u32,
    common_buttons: u32,
    title: *const u16,
    main_icon: usize,
    instruction: *const u16,
    content: *const u16,
    button_count: u32,
    buttons: *const Button,
    default_button: i32,
    radio_count: u32,
    radios: *const Button,
    default_radio: i32,
    verification: *const u16,
    expanded_information: *const u16,
    expanded_control: *const u16,
    collapsed_control: *const u16,
    footer_icon: usize,
    footer: *const u16,
    callback: usize,
    callback_data: usize,
    width: u32,
}

const _: () = assert!(std::mem::size_of::<Config>() == 160);

fn button_label(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' && chars.peek() != Some(&'&') {
            continue;
        }
        if c == '&' {
            chars.next();
        }
        result.push(c);
    }
    result
}

pub(super) unsafe fn show(
    config: *const u8,
    button: *mut i32,
    radio: *mut i32,
    verified: *mut i32,
) -> i32 {
    if config.is_null() || unsafe { config.cast::<u32>().read_unaligned() } < 160 {
        return INVALID;
    }
    let config = unsafe { config.cast::<Config>().read_unaligned() };
    if config.button_count > 64 || (config.button_count != 0 && config.buttons.is_null()) {
        return INVALID;
    }
    let text = |raw| unsafe { mead_rt::wide_to_string(raw) }.unwrap_or_default();
    let mut ids = Vec::new();
    let mut labels = Vec::new();
    for index in 0..config.button_count as usize {
        let entry = unsafe { config.buttons.add(index).read_unaligned() };
        let label = button_label(&text(entry.label));
        if label.is_empty() {
            return INVALID;
        }
        ids.push(entry.id);
        labels.push(label);
    }
    for (bit, id, label) in [
        (1, 1, "OK"),
        (2, 6, "Yes"),
        (4, 7, "No"),
        (8, 2, "Cancel"),
        (16, 4, "Retry"),
        (32, 8, "Close"),
    ] {
        if config.common_buttons & bit != 0 {
            ids.push(id);
            labels.push(label.into());
        }
    }
    if ids.is_empty() {
        ids.push(1);
        labels.push("OK".into());
    }
    let requested = config.default_button;
    let default = ids.iter().position(|&id| id == requested).unwrap_or(0);
    let title = text(config.title);
    let body = [config.instruction, config.content, config.footer]
        .iter()
        .map(|&field| text(field))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    let selected = match mead_host::linux_dialogs::choose_button(&title, &body, &labels, default) {
        Some(index) => ids[index],
        None if config.flags & 8 != 0 || ids.contains(&2) => 2,
        None => return ABORTED,
    };
    for (out, value) in [(button, selected), (radio, 0), (verified, 0)] {
        if !out.is_null() {
            unsafe { ptr::write_unaligned(out, value) };
        }
    }
    0
}
