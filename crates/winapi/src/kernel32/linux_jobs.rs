//! Windows job configuration and membership for isolated Linux children.
use mead_rt as rt;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, LazyLock, Mutex,
    },
};

const BASE: usize = 0x6a00_0000;
const ACTIVE_PROCESS: u32 = 0x0008;
const PROCESS_MEMORY: u32 = 0x0100;
const KILL_ON_CLOSE: u32 = 0x2000;

const END: usize = 0x6b00_0000;
static NEXT: AtomicUsize = AtomicUsize::new(BASE);
static JOBS: LazyLock<Mutex<HashMap<usize, Job>>> = LazyLock::new(Default::default);

struct Job {
    limits: [u8; 144],
    ui: [u8; 4],
    children: Vec<Arc<Mutex<super::ChildProcess>>>,
    total_processes: u32,
}

impl Default for Job {
    fn default() -> Self {
        Self {
            limits: [0; 144],
            ui: [0; 4],
            children: Vec::new(),
            total_processes: 0,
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
    let job = JOBS.lock().unwrap().remove(&handle);
    let Some(job) = job else {
        return Some(fail(6));
    };
    if job.flags() & KILL_ON_CLOSE != 0 {
        for child in job.children {
            let mut child = child.lock().unwrap();
            if matches!(child.process.try_wait(), Ok(None)) && child.process.kill().is_ok() {
                child.termination_code = Some(1);
            }
        }
    }
    Some(1)
}

impl Job {
    fn flags(&self) -> u32 {
        u32::from_le_bytes(self.limits[16..20].try_into().unwrap())
    }

    fn active_limit(&self) -> u32 {
        u32::from_le_bytes(self.limits[40..44].try_into().unwrap())
    }
}

pub(super) fn launch<T>(
    handles: &[usize],
    restrict_children: bool,
    spawn: impl FnOnce() -> Result<(std::process::Child, T), u32>,
) -> Result<(Arc<Mutex<super::ChildProcess>>, T), u32> {
    // Serialize admission with job updates and close until the child is registered.
    let mut jobs = if handles.is_empty() { None } else { Some(JOBS.lock().unwrap()) };
    if let Some(jobs) = &jobs {
        for (index, handle) in handles.iter().enumerate() {
            if handles[..index].contains(handle) {
                return Err(87);
            }
            let job = jobs.get(handle).ok_or(6u32)?;
            if !restrict_children || job.flags() & !(ACTIVE_PROCESS | KILL_ON_CLOSE) != 0
                || job.ui != [0; 4]
            {
                return Err(50);
            }
            if job.flags() & ACTIVE_PROCESS != 0 && job.children.len() >= job.active_limit() as usize {
                return Err(5);
            }
        }
    }
    let (process, value) = spawn()?;
    let child = Arc::new(Mutex::new(super::ChildProcess { process, termination_code: None }));
    if let Some(jobs) = &mut jobs {
        for handle in handles {
            let job = jobs.get_mut(handle).unwrap();
            job.children.push(child.clone());
            job.total_processes = job.total_processes.saturating_add(1);
        }
    }
    Ok((child, value))
}

pub(super) fn child_exited(handles: &[usize], child: &Arc<Mutex<super::ChildProcess>>) {
    if !handles.is_empty() {
        let mut jobs = JOBS.lock().unwrap();
        for handle in handles {
            if let Some(job) = jobs.get_mut(handle) {
                job.children.retain(|other| !Arc::ptr_eq(other, child));
            }
        }
    }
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
    if !job.children.is_empty() {
        return fail(50);
    }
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
    if class == 9 && flags & PROCESS_MEMORY != 0 {
        let memory = u64::from_le_bytes(source[112..120].try_into().unwrap());
        let active = u32::from_le_bytes(source[40..44].try_into().unwrap());
        rt::log(format_args!(
            "SetInformationJobObject: flags={flags:#x}, active_process_limit={active}, process_memory_limit={memory}"
        ));
    }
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
    let mut accounting = [0u8; 48];
    let source = match class {
        1 => {
            accounting[36..40].copy_from_slice(&job.total_processes.to_le_bytes());
            accounting[40..44].copy_from_slice(&(job.children.len() as u32).to_le_bytes());
            &accounting[..]
        }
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
    fn job_caps_admissions_and_kills_its_child_on_close() {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let mut limits = [0u8; 144];
        limits[16..20].copy_from_slice(&(ACTIVE_PROCESS | KILL_ON_CLOSE).to_le_bytes());
        limits[40..44].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(unsafe { SetInformationJobObject(job, 9, limits.as_ptr(), 144) }, 1);
        let (child, ()) = launch(&[job], true, || {
            Ok((std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap(), ()))
        }).unwrap();
        assert!(matches!(launch::<()>(&[job], true, || unreachable!()), Err(5)));
        assert_eq!(close(job), Some(1));
        let mut child = child.lock().unwrap();
        assert!(!child.process.wait().unwrap().success());
        assert_eq!(child.termination_code, Some(1));
    }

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
