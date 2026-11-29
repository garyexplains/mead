//! System64 deployment for the native x64 VC runtime MSI packages.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufReader};

use mead_winapi::advapi32::InstallerRegistryValue::{Dword, String as RegistryString};
use mead_winapi::{advapi32, storage};

use crate::install_msi::{leaf, TemporaryDirectory};
use crate::msi_database::{Database, Value};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn version(value: &str) -> io::Result<[u32; 4]> {
    let mut result = [0; 4];
    let mut count = 0;
    for (index, word) in value.split('.').enumerate() {
        *result
            .get_mut(index)
            .ok_or_else(|| invalid("invalid MSI product version"))? = word
            .parse()
            .map_err(|_| invalid("invalid MSI product version"))?;
        count += 1;
    }
    if count < 3 {
        return Err(invalid("invalid MSI product version"));
    }
    Ok(result)
}

fn guid(value: &str) -> bool {
    value.len() == 38
        && value.is_ascii()
        && value.starts_with('{')
        && value.ends_with('}')
        && value[1..37].split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && value[1..37]
            .bytes()
            .all(|byte| byte == b'-' || byte.is_ascii_hexdigit())
}

fn expand(text: &str, properties: &HashMap<String, String>) -> io::Result<String> {
    let mut result = String::new();
    let mut rest = text;
    while let Some((prefix, property)) = rest.split_once('[') {
        let (property, suffix) = property
            .split_once(']')
            .ok_or_else(|| invalid("invalid MSI formatted property"))?;
        let value = properties
            .get(property)
            .ok_or_else(|| invalid("unsupported MSI property reference"))?;
        result.push_str(prefix);
        result.push_str(value);
        rest = suffix;
    }
    result.push_str(rest);
    Ok(result)
}

pub fn run(guest_path: &str) -> io::Result<()> {
    let path = storage::host_path(guest_path)?;
    let mut database = Database::open(&path)?;
    let (_, rows) = database.table("Property")?;
    let props: HashMap<_, _> = rows
        .iter()
        .filter_map(|row| match row.as_slice() {
            [Value::String(key), Value::String(value)] => {
                Some((key.to_string(), value.to_string()))
            }
            _ => None,
        })
        .collect();
    let required = |key| {
        props
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| invalid("missing MSI product property"))
    };
    if required("ProductFamily")? != "VC"
        || required("ProductCPU")? != "amd64"
        || required("Manufacturer")? != "Microsoft Corporation"
    {
        return Err(invalid("unsupported MSI package profile"));
    }
    let edition = required("ProductEdition")?;
    if !matches!(edition, "RuntimeMinimum" | "RuntimeAdditional" | "Runtime") {
        return Err(invalid("unsupported VC MSI edition"));
    }
    let product = required("ProductCode")?;
    let upgrade = required("UpgradeCode")?;
    if !guid(product) || !guid(upgrade) {
        return Err(invalid("invalid VC MSI product or upgrade code"));
    }
    let version_text = required("ProductVersion")?;
    let installing_version = version(version_text)?;
    let location = r"C:\Windows\System32";
    let directory = storage::installer_destination(location)?;
    fs::create_dir_all(&directory)?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(".mead-msi-runtime.lock"))?;
    lock.lock()?;
    let servicing_edition = if edition == "Runtime" {
        "RuntimeAdditional"
    } else {
        edition
    };
    let servicing =
        format!(r"HKLM\SOFTWARE\Microsoft\DevDiv\VC\Servicing\14.0\{servicing_edition}");
    if let Some(installed) = advapi32::installer_registry_string(&servicing, "Version")? {
        if version(&installed)? > installing_version {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a newer runtime is installed",
            ));
        }
    }

    let (_, media) = database.table("Media")?;
    let [media] = media.as_slice() else {
        return Err(invalid("expected one MSI cabinet"));
    };
    let [Value::Integer(1), Value::Integer(last), _, Value::String(cabinet), _, _] =
        media.as_slice()
    else {
        return Err(invalid("unsupported MSI media record"));
    };
    let last = *last;
    let cabinet = leaf(cabinet)?;
    if cabinet.starts_with('#') {
        return Err(invalid("expected an external MSI cabinet"));
    }
    let cabinet = path.with_file_name(cabinet);
    let cabinet = storage::host_path(
        &storage::guest_file_path(&cabinet).ok_or_else(|| invalid("cabinet outside guest"))?,
    )?;
    let mut cabinet = cab::Cabinet::new(BufReader::new(fs::File::open(cabinet)?))?;

    let (_, components) = database.table("Component")?;
    let mut targets = HashMap::new();
    for row in components {
        let [Value::String(component), _, Value::String(location), Value::Integer(attrs), condition, key] =
            row.as_slice()
        else {
            return Err(invalid("invalid MSI component"));
        };
        match condition {
            Value::Null => (),
            Value::String("ARM64CHECK <> \"ARM64\"") => (),
            _ => return Err(invalid("unsupported VC MSI component condition")),
        }
        if *location == "System64Folder" && *attrs & 256 != 0 {
            let Value::String(key) = key else {
                return Err(invalid("missing VC MSI file key"));
            };
            targets.insert(component.to_string(), key.to_string());
        } else if *location != "TARGETDIR" || *attrs & 4 == 0 {
            return Err(invalid("unsupported VC MSI destination directory"));
        }
    }

    let temp = TemporaryDirectory::new(&directory)?;
    let (_, files) = database.table("File")?;
    let mut names = HashSet::new();
    let mut staged_names = Vec::new();
    for row in files {
        let [Value::String(id), Value::String(component), Value::String(name), Value::Integer(size), _, _, _, Value::Integer(sequence)] =
            row.as_slice()
        else {
            return Err(invalid("invalid MSI file record"));
        };
        if targets.get(*component).is_none_or(|key| key != id) || !(1..=last).contains(sequence) {
            return Err(invalid("unexpected VC MSI file component"));
        }
        let name = leaf(name)?.to_ascii_lowercase();
        if !name.ends_with(".dll") || !names.insert(name.clone()) {
            return Err(invalid("unexpected or repeated VC MSI file name"));
        }
        let data = {
            use std::io::Read;
            let mut data = Vec::new();
            let size = u64::try_from(*size).map_err(|_| invalid("invalid MSI file size"))?;
            cabinet
                .read_file(id)?
                .take(size + 1)
                .read_to_end(&mut data)?;
            if data.len() as u64 != size {
                return Err(invalid("MSI file size does not match cabinet"));
            }
            data
        };
        let image = mead_pe::Image::parse(&data).map_err(io::Error::other)?;
        if image.coff.machine != mead_pe::Machine::X64 || image.coff.characteristics & 0x2000 == 0 {
            return Err(invalid("VC MSI file is not an x64 DLL"));
        }
        fs::write(temp.0.join(&name), data)?;
        staged_names.push(name);
    }
    if staged_names.is_empty() || staged_names.len() != targets.len() {
        return Err(invalid("missing VC MSI DLLs"));
    }

    let (_, entries) = database.table("Registry")?;
    let mut registry = Vec::new();
    for row in entries {
        let [_, Value::Integer(root), Value::String(key), name, value, _] = row.as_slice() else {
            return Err(invalid("invalid MSI registry record"));
        };
        let hive = match root {
            -1 | 2 => "HKLM",
            _ => return Err(invalid("unsupported VC MSI registry hive")),
        };
        let path = format!(r"{hive}\{}", expand(key, &props)?);
        let name = match name {
            Value::String(name) => *name,
            Value::Null => "",
            _ => return Err(invalid("invalid MSI registry name")),
        };
        let value = match value {
            Value::Null if name == "-" => {
                registry.push((path, None));
                continue;
            }
            Value::Null => RegistryString(String::new()),
            Value::String(value) => {
                let value = expand(value, &props)?;
                if let Some(number) = value.strip_prefix('#') {
                    Dword(
                        number
                            .parse()
                            .map_err(|_| invalid("unsupported MSI registry value"))?,
                    )
                } else {
                    RegistryString(value)
                }
            }
            _ => return Err(invalid("invalid MSI registry value")),
        };
        registry.push((path, Some((name.to_owned(), value))));
    }
    let registration =
        format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{product}");
    for (name, value) in [
        ("DisplayName", required("ProductName")?),
        ("DisplayVersion", version_text),
        ("Publisher", required("Manufacturer")?),
        ("UpgradeCode", upgrade),
    ] {
        registry.push((
            registration.clone(),
            Some((name.to_owned(), RegistryString(value.to_owned()))),
        ));
    }
    let backups = temp.0.join("backup");
    fs::create_dir(&backups)?;
    for name in &staged_names {
        let target = storage::installer_destination(&format!(r"{location}\{name}"))?;
        if target.exists() {
            if !target.is_file() || target.parent() != Some(directory.as_path()) {
                return Err(invalid("invalid shared runtime replacement target"));
            }
            fs::hard_link(&target, backups.join(name))?;
        }
    }
    let mut committed = Vec::new();
    let publish = (|| {
        for name in &staged_names {
            let target = storage::installer_destination(&format!(r"{location}\{name}"))?;
            fs::rename(temp.0.join(name), &target)?;
            committed.push((name, target));
        }
        advapi32::installer_registry_write(registry)
    })();
    if let Err(error) = publish {
        for (name, target) in committed.into_iter().rev() {
            let backup = backups.join(name);
            if backup.exists() {
                fs::rename(backup, target)?;
            } else {
                fs::remove_file(target)?;
            }
        }
        return Err(error);
    }
    mead_rt::log!(format_args!(
        "installed {edition} {version_text} into {location}"
    ));
    Ok(())
}
