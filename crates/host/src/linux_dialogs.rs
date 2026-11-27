//! Desktop dialogs via Zenity and GTK. A missing helper is treated as cancellation.

mod gtk_picker;

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};

pub fn choose_file(
    save: bool,
    title: &str,
    initial_path: &str,
    filters: &[(String, String)],
) -> Option<PathBuf> {
    choose_file_with_label(save, title, initial_path, filters, "")
}

pub fn choose_file_with_label(
    save: bool,
    title: &str,
    initial_path: &str,
    filters: &[(String, String)],
    accept_label: &str,
) -> Option<PathBuf> {
    choose_paths(save, false, false, title, initial_path, filters, accept_label, "", None, &[], None)?
        .into_iter().next()
}

pub fn choose_open_paths(
    directories: bool,
    title: &str,
    initial_path: &str,
    filters: &[(String, String)],
    accept_label: &str,
) -> Option<Vec<PathBuf>> {
    choose_paths(false, directories, true, title, initial_path, filters, accept_label, "", None, &[], None)
}

pub fn choose_paths(
    save: bool, directories: bool, multiple: bool, title: &str, initial_path: &str,
    filters: &[(String, String)], accept_label: &str, cancel_label: &str,
    file_name_label: Option<&str>, places: &[(PathBuf, bool)],
    closed: Option<&dyn Fn() -> bool>,
) -> Option<Vec<PathBuf>> {
    if let Some(file_name_label) = file_name_label {
        let picker = gtk_picker::Picker {
            save,
            directories,
            multiple,
            title: title.into(),
            initial_path: initial_path.into(),
            filters: filters.to_vec(),
            accept_label: accept_label.into(),
            cancel_label: cancel_label.into(),
            file_name_label: file_name_label.into(),
            places: places.iter().map(|(path, _)| path.clone()).collect(),
        };
        if let Some(result) = gtk_picker::choose(picker, closed.unwrap_or(&|| false)) {
            return result;
        }
    }
    const SEPARATOR: char = '\u{1f}';
    let mut command = Command::new("zenity");
    let bookmarks = if places.is_empty() {
        None
    } else {
        let config = PickerConfig::with_bookmarks(places).ok()?;
        command.env("XDG_CONFIG_HOME", &config.0);
        Some(config)
    };
    command.args(["--file-selection", "--modal", "--title", title]);
    if !accept_label.is_empty() {
        command.arg("--ok-label").arg(accept_label);
    }
    if !cancel_label.is_empty() {
        command.arg("--cancel-label").arg(cancel_label);
    }
    if save {
        command.arg("--save");
    }
    if directories {
        command.arg("--directory");
    }
    if multiple {
        command.arg("--multiple").arg(format!("--separator={SEPARATOR}"));
    }
    if !initial_path.is_empty() {
        command.arg("--filename").arg(initial_path);
    }
    for (name, patterns) in filters {
        command
            .arg("--file-filter")
            .arg(format!("{name} | {patterns}"));
    }
    let output = if let Some(closed) = closed {
        picker_output(&mut command, closed)?
    } else {
        let output = command.output().ok()?;
        output.status.success().then_some(output.stdout)?
    };
    drop(bookmarks);
    let path = String::from_utf8(output).ok()?;
    let path = path.strip_suffix('\n').unwrap_or(&path);
    if path.is_empty() {
        return None;
    }
    if multiple {
        Some(path.split(SEPARATOR).map(PathBuf::from).collect())
    } else {
        Some(vec![PathBuf::from(path)])
    }
}

struct PickerConfig(PathBuf);

impl PickerConfig {
    fn with_bookmarks(places: &[(PathBuf, bool)]) -> std::io::Result<Self> {
        use std::{fs, os::unix::fs::DirBuilderExt, sync::atomic::{AtomicU64, Ordering}};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mead-picker-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default().as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let config = Self(path);
        let current = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
        let original = current.and_then(|dir| fs::read_to_string(dir.join("gtk-3.0/bookmarks")).ok())
            .unwrap_or_default();
        let mut added: Vec<_> = places.iter().map(|(path, top)| (folder_uri(path), *top)).collect();
        let mut bookmarks = Vec::new();
        for line in original.lines() {
            let uri = line.split_once(' ').map_or(line, |(uri, _)| uri);
            if !added.iter().any(|(added, _)| added == uri) {
                bookmarks.push(line.to_owned());
            }
        }
        let bottom = added.extract_if(.., |(_, top)| !*top).map(|(uri, _)| uri).collect::<Vec<_>>();
        let mut contents: Vec<_> = added.into_iter().map(|(uri, _)| uri).collect();
        contents.extend(bookmarks);
        contents.extend(bottom);
        let gtk = config.0.join("gtk-3.0");
        fs::create_dir(&gtk)?;
        fs::write(gtk.join("bookmarks"), contents.join("\n") + "\n")?;
        Ok(config)
    }
}

impl Drop for PickerConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn folder_uri(path: &Path) -> String {
    use std::fmt::Write;
    let mut uri = String::from("file://");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

fn picker_output(command: &mut Command, closed: &dyn Fn() -> bool) -> Option<Vec<u8>> {
    if closed() {
        return None;
    }
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().ok()?;
    let mut stdout = child.stdout.take().unwrap();
    std::thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).ok()?;
            Some(bytes)
        });
        let status = wait_for_dialog(&mut child, closed);
        let bytes = reader.join().ok()??;
        status?.success().then_some(bytes)
    })
}

fn wait_for_dialog(child: &mut Child, closed: &dyn Fn() -> bool) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (!closed()).then_some(status),
            Ok(None) if !closed() => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn picker_bookmarks_encode_paths_and_are_removed_on_drop() {
        let config = PickerConfig::with_bookmarks(&[
            (PathBuf::from("/tmp/Mead top #"), true),
            (PathBuf::from("/tmp/Mead bottom\n"), false),
        ]).unwrap();
        let contents = std::fs::read_to_string(config.0.join("gtk-3.0/bookmarks")).unwrap();
        assert_eq!(contents.lines().next(), Some("file:///tmp/Mead%20top%20%23"));
        assert_eq!(contents.lines().last(), Some("file:///tmp/Mead%20bottom%0A"));
        let path = config.0.clone();
        drop(config);
        assert!(!path.exists());
    }

    #[test]
    fn picker_reads_stdout_and_terminates_on_close() {
        let mut accepted = Command::new("sh");
        accepted.args(["-c", "printf '%s\\n' /selected"]);
        assert_eq!(picker_output(&mut accepted, &|| false).as_deref(), Some(b"/selected\n".as_slice()));

        let mut running = Command::new("sleep");
        running.arg("30");
        let polled = Cell::new(false);
        let started = std::time::Instant::now();
        assert_eq!(picker_output(&mut running, &|| polled.replace(true)), None);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

pub fn choose_folder(title: &str, initial: &std::path::Path) -> Option<PathBuf> {
    choose_folder_with_label(title, initial, "")
}

pub fn choose_folder_with_label(
    title: &str,
    initial: &std::path::Path,
    accept_label: &str,
) -> Option<PathBuf> {
    let mut command = Command::new("zenity");
    command.args(["--file-selection", "--directory", "--modal", "--title", title]);
    command.arg("--filename").arg(initial.join(""));
    if !accept_label.is_empty() {
        command.arg("--ok-label").arg(accept_label);
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(PathBuf::from(text.strip_suffix('\n')?))
}

pub fn message(title: &str, body: &str, kind: u32) -> Option<i32> {
    message_with_close(title, body, kind, None)
}

pub fn message_with_close(
    title: &str,
    body: &str,
    kind: u32,
    closed: Option<&dyn Fn() -> bool>,
) -> Option<i32> {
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
    let status = if let Some(closed) = closed {
        if closed() {
            return None;
        }
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        wait_for_dialog(&mut child, closed)?
    } else {
        command.output().ok()?.status
    };
    match (buttons, status.code()?) {
        (4, 0) => Some(6),
        (4, 1) => Some(7),
        (_, 0) => Some(1),
        (_, 1) => Some(2),
        _ => None,
    }
}

/// Show a modal prompt and return the index of the button the user selected.
/// Closing the dialog, or a failed helper, never confirms the default button.
pub fn choose_button(title: &str, body: &str, buttons: &[String], default: usize) -> Option<usize> {
    let primary = buttons.get(default)?;
    let mut command = Command::new("zenity");
    command.args([
        "--info",
        "--modal",
        "--no-markup",
        "--title",
        title,
        "--text",
        body,
        "--ok-label",
        primary,
    ]);
    for (index, label) in buttons.iter().enumerate() {
        if index != default {
            command.arg("--extra-button").arg(label);
        }
    }
    let output = command.output().ok()?;
    if !matches!(output.status.code(), Some(0 | 1)) {
        return None;
    }
    let selected = std::str::from_utf8(&output.stdout).ok()?;
    let selected = selected.strip_suffix('\n').unwrap_or(selected);
    if selected.is_empty() {
        return output.status.success().then_some(default);
    }
    buttons
        .iter()
        .enumerate()
        .find_map(|(index, label)| (index != default && label == selected).then_some(index))
}
