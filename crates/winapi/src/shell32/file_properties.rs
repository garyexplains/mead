//! Filesystem property summary for a Shell data-object selection.

use std::path::Path;

const INVALID: i32 = 0x8007_0057u32 as i32;
const UNSUPPORTED: i32 = 0x8000_4001u32 as i32;

fn merge<T: PartialEq>(current: &mut Option<Option<T>>, value: T) {
    match current {
        None => *current = Some(Some(value)),
        Some(Some(previous)) if *previous != value => *current = Some(None),
        _ => {}
    }
}

fn display(current: Option<Option<String>>) -> String {
    current
        .flatten()
        .unwrap_or_else(|| "(multiple values)".into())
}

fn summary(paths: &[String]) -> Result<String, i32> {
    if paths.is_empty() {
        return Err(INVALID);
    }
    let (mut location, mut kind, mut readonly) = (None, None, None);
    let (mut total, mut files, mut folders) = (0u64, 0usize, 0usize);
    for path in paths {
        let host = crate::storage::host_path(path)
            .map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)?;
        let metadata = std::fs::metadata(&host)
            .map_err(|error| (0x8007_0000 | crate::storage::file_error(&error)) as i32)?;
        let location_name = path
            .rsplit_once(['\\', '/'])
            .map_or("", |(parent, _)| parent);
        merge(&mut location, location_name.to_owned());
        merge(
            &mut readonly,
            if metadata.permissions().readonly() {
                "Yes".to_owned()
            } else {
                "No".to_owned()
            },
        );
        if metadata.is_dir() {
            folders += 1;
            merge(&mut kind, "File folder".to_owned());
        } else {
            files += 1;
            total = total.saturating_add(metadata.len());
            let extension = Path::new(&host)
                .extension()
                .and_then(|extension| extension.to_str());
            merge(
                &mut kind,
                extension.map_or_else(
                    || "File".to_owned(),
                    |ext| format!("{} file", ext.to_uppercase()),
                ),
            );
        }
    }
    let mut details = String::new();
    if paths.len() == 1 {
        details.push_str(paths[0].rsplit(['\\', '/']).next().unwrap_or(&paths[0]));
        details.push_str("\n\n");
    }
    details.push_str(&format!(
        "{files} file(s), {folders} folder(s)\n\nType\n{}\n\nLocation\n{}\n\nRead-only\n{}",
        display(kind),
        display(location),
        display(readonly),
    ));
    if files != 0 {
        details.push_str(&format!("\n\nSelected file size\n{total} bytes"));
    }
    Ok(details)
}

pub unsafe extern "win64" fn SHMultiFileProperties(data_object: usize, flags: u32) -> i32 {
    if data_object == 0 || flags != 0 {
        return INVALID;
    }
    let Some(paths) =
        (unsafe { crate::ole::drop_data::file_paths(data_object, false, true, 4096) })
    else {
        return UNSUPPORTED;
    };
    let details = match summary(&paths) {
        Ok(details) => details,
        Err(error) => return error,
    };
    if mead_host::linux_dialogs::message("Properties", &details, 0).is_some() {
        0
    } else {
        UNSUPPORTED
    }
}

#[test]
fn file_properties_merges_types_and_totals_file_sizes() {
    let binary = std::env::current_exe().unwrap();
    let size = std::fs::metadata(&binary).unwrap().len();
    let parent = binary.parent().unwrap().to_string_lossy().into_owned();
    let selection = [binary.to_string_lossy().into_owned(), parent];
    let details = summary(&selection).unwrap();
    assert!(details.contains("1 file(s), 1 folder(s)"));
    assert!(details.contains("Type\n(multiple values)"));
    assert!(details.contains(&format!("Selected file size\n{size} bytes")));
}
