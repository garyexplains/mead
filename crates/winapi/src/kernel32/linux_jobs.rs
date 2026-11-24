//! Configuration for empty Windows job objects on Linux.
use mead_rt as rt;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        LazyLock, Mutex,
    },
};

const BASE: usize = 0x6a00_0000;
const END: usize = 0x6b00_0000;
static NEXT: AtomicUsize = AtomicUsize::new(BASE);
static JOBS: LazyLock<Mutex<HashMap<usize, Job>>> = LazyLock::new(Default::default);

struct Job {
    limits: [u8; 144],
    ui: [u8; 4],
}

impl Default for Job {
    fn default() -> Self {
        Self {
            limits: [0; 144],
            ui: [0; 4],
        }
    }
}

fn fail(error: u32) -> i32 {
    rt::set_guest_last_error(error);
    0
}

pub(crate) fn close(handle: usize) -> Option<i32> {
    if !(BASE..END).contains(&handle) {
        return None;
    }
    Some(if JOBS.lock().unwrap().remove(&handle).is_some() {
        1
    } else {
        fail(6)
    })
}

pub unsafe extern "win64" fn CreateJobObjectW(attributes: *const u8, name: *const u16) -> usize {
    if !name.is_null() && unsafe { name.read_unaligned() } != 0 {
        return fail(50) as usize;
    }
    if !attributes.is_null()
        && (unsafe { attributes.cast::<u32>().read_unaligned() } < 24
            || unsafe { attributes.add(8).cast::<usize>().read_unaligned() } != 0
            || unsafe { attributes.add(16).cast::<i32>().read_unaligned() } != 0)
    {
        return fail(50) as usize;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    if handle >= END {
        return fail(8) as usize;
    }
    JOBS.lock().unwrap().insert(handle, Job::default());
    rt::set_guest_last_error(0);
    handle
}

pub unsafe extern "win64" fn SetInformationJobObject(
    handle: usize,
    class: u32,
    information: *const u8,
    length: u32,
) -> i32 {
    let mut jobs = JOBS.lock().unwrap();
    let Some(job) = jobs.get_mut(&handle) else {
        return fail(6);
    };
    let destination = match class {
        2 => &mut job.limits[..64], // JobObjectBasicLimitInformation
        4 => &mut job.ui[..],       // JobObjectBasicUIRestrictions
        9 => &mut job.limits[..],   // JobObjectExtendedLimitInformation
        _ => return fail(50),
    };
    if information.is_null() || (length as usize) < destination.len() {
        return fail(87);
    }
    let source = unsafe { std::slice::from_raw_parts(information, destination.len()) };
    let flags = if class == 4 { source } else { &source[16..20] };
    let flags = u32::from_le_bytes(flags.try_into().unwrap());
    let permitted = match class {
        2 => 0xff,
        4 => 0xff,
        _ => 0x7fff,
    };
    if flags & !permitted != 0 {
        return fail(87);
    }
    destination.copy_from_slice(source);
    if class == 9 {
        // I/O and peak usage fields are read-only accounting data.
        destination[64..112].fill(0);
        destination[128..].fill(0);
    }
    1
}

pub unsafe extern "win64" fn QueryInformationJobObject(
    handle: usize,
    class: u32,
    information: *mut u8,
    length: u32,
    returned: *mut u32,
) -> i32 {
    let jobs = JOBS.lock().unwrap();
    let Some(job) = jobs.get(&handle) else {
        return fail(6);
    };
    let source = match class {
        1 => &[0u8; 48][..], // No processes have been assigned.
        2 => &job.limits[..64],
        4 => &job.ui[..],
        9 => &job.limits[..],
        _ => return fail(50),
    };
    if information.is_null() || (length as usize) < source.len() {
        return fail(122);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(source.as_ptr(), information, source.len());
        if !returned.is_null() {
            returned.write_unaligned(source.len() as u32);
        }
    }
    1
}

pub extern "win64" fn AssignProcessToJobObject(handle: usize, process: usize) -> i32 {
    if !JOBS.lock().unwrap().contains_key(&handle) || super::GetProcessId(process) == 0 {
        return fail(6);
    }
    // The process launcher must enforce these limits before assignment can succeed.
    fail(50)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn empty_job_retains_limits_and_refuses_unenforced_assignment() {
        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            assert_ne!(job, 0);
            let mut limits = [0u8; 144];
            limits[16..20].copy_from_slice(&0x2008u32.to_le_bytes());
            limits[40..44].copy_from_slice(&1u32.to_le_bytes());
            assert_eq!(SetInformationJobObject(job, 9, limits.as_ptr(), 144), 1);
            let mut result = [0u8; 144];
            assert_eq!(
                QueryInformationJobObject(job, 9, result.as_mut_ptr(), 144, ptr::null_mut()),
                1
            );
            assert_eq!(result, limits);
            assert_eq!(
                AssignProcessToJobObject(job, super::super::GetCurrentProcess()),
                0
            );
            assert_eq!(rt::guest_last_error(), 50);
            assert_eq!(close(job), Some(1));
        }
    }
}
