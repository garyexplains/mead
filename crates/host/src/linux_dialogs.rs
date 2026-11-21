//! Desktop dialogs via Zenity. A missing helper is treated as cancellation.

use std::{path::PathBuf, process::Command};

pub fn choose_file(
    save: bool,
    title: &str,
    initial_path: &str,
    filters: &[(String, String)],
) -> Option<PathBuf> {
    let mut command = Command::new("zenity");
    command.args(["--file-selection", "--modal", "--title", title]);
    if save {
        command.arg("--save");
    }
    if !initial_path.is_empty() {
        command.arg("--filename").arg(initial_path);
    }
    for (name, patterns) in filters {
        command
            .arg("--file-filter")
            .arg(format!("{name} | {patterns}"));
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    Some(PathBuf::from(path.strip_suffix('\n').unwrap_or(&path)))
}

pub fn choose_folder(title: &str, initial: &std::path::Path) -> Option<PathBuf> {
    let output = Command::new("zenity")
        .args([
            "--file-selection",
            "--directory",
            "--modal",
            "--title",
            title,
            "--filename",
        ])
        .arg(initial.join(""))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(PathBuf::from(text.strip_suffix('\n')?))
}

pub fn message(title: &str, body: &str, kind: u32) -> Option<i32> {
    let buttons = kind & 0xf;
    let mode = if matches!(buttons, 1 | 4) {
        "--question"
    } else {
        match kind & 0xf0 {
            0x10 => "--error",
            0x30 => "--warning",
            _ => "--info",
        }
    };
    let mut command = Command::new("zenity");
    command.args([
        mode,
        "--modal",
        "--title",
        title,
        "--text",
        body,
        "--no-markup",
    ]);
    match buttons {
        1 => {
            command.args(["--ok-label", "OK", "--cancel-label", "Cancel"]);
        }
        4 => {
            command.args(["--ok-label", "Yes", "--cancel-label", "No"]);
        }
        _ => {}
    }
    match (buttons, command.output().ok()?.status.code()?) {
        (4, 0) => Some(6),
        (4, 1) => Some(7),
        (_, 0) => Some(1),
        (_, 1) => Some(2),
        _ => None,
    }
}
