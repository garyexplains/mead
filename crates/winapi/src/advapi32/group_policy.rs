use super::{Registry, registry_file};
use crate::sync::{SetEvent, close_sync_handle, duplicate_event_for_signal};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Watchers {
    registrations: HashMap<usize, Registration>,
    running: bool,
}

struct Registration {
    event: usize,
    machine: bool,
    previous: Registry,
}

static WATCHERS: LazyLock<Mutex<Watchers>> = LazyLock::new(Default::default);

fn policy_snapshots() -> Result<[Registry; 2], i32> {
    registry_file::access(false, |registry| {
        let mut snapshots = [Registry::new(), Registry::new()];
        for (key, values) in registry.iter() {
            let (hive, path) = key.split_once('\\').unwrap_or((key, ""));
            let index = match hive {
                "HKCU" => 0,
                "HKLM" => 1,
                _ => continue,
            };
            if [
                r"software\policies",
                r"software\microsoft\windows\currentversion\policies",
            ]
            .iter()
            .any(|root| {
                path == *root
                    || path
                        .strip_prefix(root)
                        .is_some_and(|rest| rest.starts_with('\\'))
            }) {
                snapshots[index].insert(key.clone(), values.clone());
            }
        }
        Ok(snapshots)
    })
}

fn observe() {
    loop {
        std::thread::sleep(Duration::from_millis(250));
        let mut watchers = WATCHERS.lock().unwrap();
        if watchers.registrations.is_empty() {
            watchers.running = false;
            return;
        }
        if let Ok(snapshots) = policy_snapshots() {
            for registration in watchers.registrations.values_mut() {
                let current = &snapshots[usize::from(registration.machine)];
                if *current != registration.previous {
                    registration.previous.clone_from(current);
                    SetEvent(registration.event);
                }
            }
        }
    }
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

pub extern "win64" fn RegisterGPNotification(event: usize, machine: i32) -> i32 {
    let mut watchers = WATCHERS.lock().unwrap();
    if watchers.registrations.contains_key(&event) {
        return fail(183);
    }
    let Ok(snapshots) = policy_snapshots() else {
        return fail(1016);
    };
    let machine = machine != 0;
    let duplicate = match duplicate_event_for_signal(event) {
        Ok(duplicate) => duplicate,
        Err(error) => return fail(error),
    };
    if !watchers.running {
        if std::thread::Builder::new()
            .name("mead-group-policy".into())
            .spawn(observe)
            .is_err()
        {
            close_sync_handle(duplicate);
            return fail(8);
        }
        watchers.running = true;
    }
    let previous = snapshots.into_iter().nth(usize::from(machine)).unwrap();
    watchers.registrations.insert(
        event,
        Registration {
            event: duplicate,
            machine,
            previous,
        },
    );
    1
}

pub extern "win64" fn UnregisterGPNotification(event: usize) -> i32 {
    let Some(registration) = WATCHERS.lock().unwrap().registrations.remove(&event) else {
        return fail(6);
    };
    close_sync_handle(registration.event);
    1
}
