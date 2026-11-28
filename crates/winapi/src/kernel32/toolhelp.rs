//! Tool Help snapshots of processes visible to the guest.
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use mead_rt as rt;

const BASE: usize = 0x6300_0000;
const END: usize = 0x6400_0000;
const SNAP_PROCESS: u32 = 2;
const MAX_PATH: usize = 260;

static NEXT: AtomicUsize = AtomicUsize::new(BASE);
static SNAPSHOTS: LazyLock<Mutex<HashMap<usize, Snapshot>>> = LazyLock::new(Default::default);

struct Process {
    pid: u32,
    parent: u32,
    threads: u32,
    image: String,
}

struct Snapshot {
    entries: Vec<Process>,
    next: usize,
}

fn process_status(pid: u32) -> Option<(u32, u32)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |key| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key)?.trim().parse::<u32>().ok())
    };
    Some((field("PPid:")?, field("Threads:")?))
}

fn executable_name(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn collect_processes() -> Vec<Process> {
    let own = super::GetCurrentProcessId();
    let mut entries = vec![Process {
        pid: own,
        parent: 0,
        threads: process_status(own).map_or(1, |(_, threads)| threads),
        image: executable_name(&rt::guest_args().first().cloned().unwrap_or_default()),
    }];
    // Use the guest process table for visibility; procfs only supplies live
    // status for the process IDs already known to Mead.
    let children: BTreeMap<_, _> = super::CHILD_EXIT_CODES
        .lock()
        .unwrap()
        .values()
        .filter(|child| child.child.is_some())
        .filter_map(|child| Some((child.pid, child.image_name.clone()?)))
        .collect();
    for (pid, image) in children {
        if let Some((parent, threads)) = process_status(pid).filter(|(parent, _)| *parent == own) {
            entries.push(Process {
                pid,
                parent,
                threads,
                image: executable_name(&image),
            });
        }
    }
    entries
}

pub extern "win64" fn CreateToolhelp32Snapshot(flags: u32, _process: u32) -> usize {
    if flags != SNAP_PROCESS {
        rt::set_guest_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED
        return usize::MAX;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    if handle >= END {
        rt::set_guest_last_error(8);
        return usize::MAX;
    }
    let entries = collect_processes();
    SNAPSHOTS
        .lock()
        .unwrap()
        .insert(handle, Snapshot { entries, next: 0 });
    handle
}

pub(crate) fn close(handle: usize) -> Option<i32> {
    if !(BASE..END).contains(&handle) {
        return None;
    }
    let closed = SNAPSHOTS.lock().unwrap().remove(&handle).is_some();
    if !closed {
        rt::set_guest_last_error(6);
    }
    Some(i32::from(closed))
}

unsafe fn process_entry(
    handle: usize,
    output: *mut u8,
    first: bool,
    unicode: bool,
    guest32: bool,
) -> i32 {
    let name_offset = if guest32 { 36 } else { 44 };
    let length = (name_offset + MAX_PATH * if unicode { 2 } else { 1 })
        .next_multiple_of(if guest32 { 4 } else { 8 });
    if output.is_null() {
        rt::set_guest_last_error(87);
        return 0;
    }
    if unsafe { output.cast::<u32>().read_unaligned() } < length as u32 {
        rt::set_guest_last_error(122);
        return 0;
    }
    let mut snapshots = SNAPSHOTS.lock().unwrap();
    let Some(snapshot) = snapshots.get_mut(&handle) else {
        rt::set_guest_last_error(6);
        return 0;
    };
    if first {
        snapshot.next = 0;
    }
    let Some(entry) = snapshot.entries.get(snapshot.next) else {
        rt::set_guest_last_error(18); // ERROR_NO_MORE_FILES
        return 0;
    };
    unsafe {
        output.write_bytes(0, length);
        output.cast::<u32>().write_unaligned(length as u32);
        output.add(8).cast::<u32>().write_unaligned(entry.pid);
        output
            .add(name_offset - 16)
            .cast::<u32>()
            .write_unaligned(entry.threads);
        output
            .add(name_offset - 12)
            .cast::<u32>()
            .write_unaligned(entry.parent);
        output.add(name_offset - 8).cast::<i32>().write_unaligned(8);
        let mut offset = name_offset;
        for character in entry.image.chars() {
            if unicode {
                let mut units = [0u16; 2];
                let units = character.encode_utf16(&mut units);
                if offset + units.len() * 2 >= name_offset + MAX_PATH * 2 {
                    break;
                }
                for &mut unit in units {
                    output.add(offset).cast::<u16>().write_unaligned(unit);
                    offset += 2;
                }
            } else {
                let mut bytes = [0u8; 4];
                let bytes = character.encode_utf8(&mut bytes).as_bytes();
                if offset + bytes.len() >= name_offset + MAX_PATH {
                    break;
                }
                output
                    .add(offset)
                    .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
                offset += bytes.len();
            }
        }
    }
    snapshot.next += 1;
    1
}

pub unsafe extern "win64" fn Process32First(handle: usize, output: *mut u8) -> i32 {
    unsafe { process_entry(handle, output, true, false, false) }
}

pub unsafe extern "win64" fn Process32Next(handle: usize, output: *mut u8) -> i32 {
    unsafe { process_entry(handle, output, false, false, false) }
}

pub unsafe extern "win64" fn Process32FirstW(handle: usize, output: *mut u8) -> i32 {
    unsafe { process_entry(handle, output, true, true, false) }
}

pub unsafe extern "win64" fn Process32NextW(handle: usize, output: *mut u8) -> i32 {
    unsafe { process_entry(handle, output, false, true, false) }
}

pub unsafe fn process_entry32(handle: usize, output: *mut u8, first: bool, unicode: bool) -> i32 {
    unsafe { process_entry(handle, output, first, unicode, true) }
}

#[test]
fn process_snapshot_walk_checks_layout_and_handle_lifetime() {
    let snapshot = CreateToolhelp32Snapshot(SNAP_PROCESS, u32::MAX);
    assert_ne!(snapshot, usize::MAX);
    let mut output = [0u8; 568];
    let set_size = |output: &mut [u8], size: u32| output[..4].copy_from_slice(&size.to_le_bytes());
    let field =
        |output: &[u8], offset| u32::from_le_bytes(output[offset..offset + 4].try_into().unwrap());

    set_size(&mut output, 296);
    unsafe {
        assert_eq!(Process32First(snapshot, output.as_mut_ptr()), 0);
        assert_eq!(rt::guest_last_error(), 122);
        assert_eq!(
            process_entry32(snapshot, output.as_mut_ptr(), true, false),
            1
        );
        assert_eq!(field(&output, 0), 296);
        assert_eq!(field(&output, 8), super::GetCurrentProcessId());
        assert!(field(&output, 20) > 0);
        assert_eq!(field(&output, 28), 8);
        set_size(&mut output, 568);
        assert_eq!(Process32FirstW(snapshot, output.as_mut_ptr()), 1);
        assert_eq!(field(&output, 0), 568);
        assert_eq!(field(&output, 8), super::GetCurrentProcessId());
        assert!(field(&output, 28) > 0);
        while Process32NextW(snapshot, output.as_mut_ptr()) != 0 {}
        assert_eq!(rt::guest_last_error(), 18);
        assert_eq!(Process32FirstW(snapshot, output.as_mut_ptr()), 1);
        assert_eq!(crate::storage::CloseHandle(snapshot), 1);
        assert_eq!(Process32NextW(snapshot, output.as_mut_ptr()), 0);
        assert_eq!(rt::guest_last_error(), 6);
    }
}
