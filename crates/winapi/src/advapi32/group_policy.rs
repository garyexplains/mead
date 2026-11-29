use super::{registry_watch, Registry};
use crate::sync::{close_sync_handle, duplicate_event_for_signal, SetEvent};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[derive(Default)]
struct Watchers {
    registrations: HashMap<usize, Registration>,
}

struct Registration {
    event: usize,
    machine: bool,
    previous: Registry,
}

static WATCHERS: LazyLock<Mutex<Watchers>> = LazyLock::new(Default::default);

fn policy_snapshots(registry: &Registry) -> [Registry; 2] {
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
    snapshots
}

pub(super) fn registry_changed(registry: &Registry) {
    let mut watchers = WATCHERS.lock().unwrap();
    if watchers.registrations.is_empty() {
        return;
    }
    let snapshots = policy_snapshots(registry);
    for registration in watchers.registrations.values_mut() {
        let current = &snapshots[usize::from(registration.machine)];
        if *current != registration.previous {
            registration.previous.clone_from(current);
            SetEvent(registration.event);
        }
    }
}

fn fail(error: u32) -> i32 {
    mead_rt::set_guest_last_error(error);
    0
}

pub extern "win64" fn RegisterGPNotification(event: usize, machine: i32) -> i32 {
    let registered = registry_watch::with_snapshot(|registry| {
        let mut watchers = WATCHERS.lock().unwrap();
        if watchers.registrations.contains_key(&event) {
            return Err(183);
        }
        let machine = machine != 0;
        let duplicate = duplicate_event_for_signal(event).map_err(|error| error as i32)?;
        let previous = policy_snapshots(registry)
            .into_iter()
            .nth(usize::from(machine))
            .unwrap();
        watchers.registrations.insert(
            event,
            Registration {
                event: duplicate,
                machine,
                previous,
            },
        );
        Ok(())
    });
    registered.map_or_else(|error| fail(error as u32), |()| 1)
}

pub extern "win64" fn UnregisterGPNotification(event: usize) -> i32 {
    let Some(registration) = WATCHERS.lock().unwrap().registrations.remove(&event) else {
        return fail(6);
    };
    close_sync_handle(registration.event);
    1
}
