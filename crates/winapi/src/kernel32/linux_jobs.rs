//! Windows job configuration and membership for isolated Linux children.
use crate::sync::io_completion::JobNotifications;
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
const DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0400;
const BREAKAWAY_OK: u32 = 0x0800;
const SILENT_BREAKAWAY_OK: u32 = 0x1000;
const KILL_ON_CLOSE: u32 = 0x2000;
pub(crate) const UI_RESTRICTIONS_ENV: &str = "MEAD_JOB_UI_RESTRICTIONS";
pub(crate) const UI_READ_CLIPBOARD: u32 = 2;
pub(crate) const UI_WRITE_CLIPBOARD: u32 = 4;
pub(crate) const UI_DESKTOP: u32 = 0x40;

pub(crate) fn restricts_ui(mask: u32) -> bool {
    static RESTRICTIONS: LazyLock<u32> = LazyLock::new(|| {
        std::env::var(UI_RESTRICTIONS_ENV).ok()
            .and_then(|value| value.parse().ok()).unwrap_or(0)
    });
    if *RESTRICTIONS & mask != 0 {
        rt::set_guest_last_error(5);
        return true;
    }
    false
}

const ACTIVE_PROCESS_ZERO: u32 = 4;
const NEW_PROCESS: u32 = 6;
const EXIT_PROCESS: u32 = 7;

const END: usize = 0x6b00_0000;
static NEXT: AtomicUsize = AtomicUsize::new(BASE);
static JOBS: LazyLock<Mutex<HashMap<usize, Job>>> = LazyLock::new(Default::default);

struct Job {
    limits: [u8; 144],
    ui: [u8; 4],
    children: Vec<JobMember>,
    completion: Option<JobNotifications>,
    total_processes: u32,
}

struct JobMember {
    child: Arc<Mutex<super::ChildProcess>>,
    pid: u32,
}

impl Default for Job {
    fn default() -> Self {
        Self {
            limits: [0; 144],
            ui: [0; 4],
            children: Vec::new(),
            completion: None,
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
            let _ = terminate_member(&child, 1);
        }
    }
    Some(1)
}

fn terminate_member(member: &JobMember, exit_code: u32) -> std::io::Result<()> {
    let mut child = member.child.lock().unwrap();
    if child.process.try_wait()?.is_none() {
        child.process.kill()?;
        child.termination_code = Some(exit_code);
    }
    Ok(())
}

pub extern "win64" fn TerminateJobObject(handle: usize, exit_code: u32) -> i32 {
    let jobs = JOBS.lock().unwrap();
    let Some(job) = jobs.get(&handle) else { return fail(6) };
    let mut failure = None;
    for member in &job.children {
        if let Err(error) = terminate_member(member, exit_code) {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(1, |error| fail(crate::storage::file_error(&error)))
}

impl Job {
    fn flags(&self) -> u32 {
        u32::from_le_bytes(self.limits[16..20].try_into().unwrap())
    }

    fn active_limit(&self) -> u32 {
        u32::from_le_bytes(self.limits[40..44].try_into().unwrap())
    }

    fn add(&mut self, child: Arc<Mutex<super::ChildProcess>>, pid: u32) {
        self.children.push(JobMember { child, pid });
        self.total_processes = self.total_processes.saturating_add(1);
        if let Some(port) = &self.completion {
            port.send(NEW_PROCESS, pid);
        }
    }
}

pub(super) fn launch<T>(
    handles: &[usize],
    restrict_children: bool,
    spawn: impl FnOnce(Option<usize>, u32) -> Result<(std::process::Child, T), u32>,
) -> Result<(Arc<Mutex<super::ChildProcess>>, T), u32> {
    // Serialize admission with job updates and close until the child is registered.
    let mut jobs = if handles.is_empty() { None } else { Some(JOBS.lock().unwrap()) };
    let mut commit_limit = None;
    let mut ui_restrictions = 0;
    if let Some(jobs) = &jobs {
        for (index, handle) in handles.iter().enumerate() {
            if handles[..index].contains(handle) {
                return Err(87);
            }
            let job = jobs.get(handle).ok_or(6u32)?;
            // Isolated guests terminate on an unhandled fault and cannot
            // display a Windows crash dialog.
            const SUPPORTED: u32 = ACTIVE_PROCESS | PROCESS_MEMORY | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_CLOSE;
            if !restrict_children || job.flags() & !SUPPORTED != 0 {
                if std::env::var_os("MEAD_TRACE_ISOLATED_CHILD").is_some() {
                    let ui = u32::from_le_bytes(job.ui);
                    rt::log(format_args!(
                        "Job launch rejected: flags={:#x}, UI restrictions={ui:#x}, child restriction={restrict_children}",
                        job.flags()
                    ));
                }
                return Err(50);
            }
            // The isolated backend has no host UI connection, shared atom
            // table, system parameter mutations, or host shutdown API.
            ui_restrictions |= u32::from_le_bytes(job.ui);
            if job.flags() & PROCESS_MEMORY != 0 {
                let bytes = usize::from_le_bytes(job.limits[112..120].try_into().unwrap());
                commit_limit = Some(commit_limit.map_or(bytes, |limit: usize| limit.min(bytes)));
            }
            if job.flags() & ACTIVE_PROCESS != 0 && job.children.len() >= job.active_limit() as usize {
                return Err(5);
            }
        }
    }
    let (process, value) = spawn(commit_limit, ui_restrictions)?;
    let pid = process.id();
    let child = Arc::new(Mutex::new(super::ChildProcess { process, termination_code: None }));
    if let Some(jobs) = &mut jobs {
        for handle in handles {
            let job = jobs.get_mut(handle).unwrap();
            job.add(child.clone(), pid);
        }
    }
    Ok((child, value))
}

pub(super) fn child_exited(child: &Arc<Mutex<super::ChildProcess>>) {
    for job in JOBS.lock().unwrap().values_mut() {
        if let Some(index) = job.children.iter().position(|member| Arc::ptr_eq(&member.child, child)) {
            let member = job.children.swap_remove(index);
            if let Some(port) = &job.completion {
                port.send(EXIT_PROCESS, member.pid);
                if job.children.is_empty() {
                    port.send(ACTIVE_PROCESS_ZERO, 0);
                }
            }
        }
    }
}

pub unsafe extern "win64" fn CreateJobObjectW(attributes: *const u8, name: *const u16) -> usize {
    if !name.is_null() && unsafe { name.read_unaligned() } != 0 {
        return fail(50) as usize;
    }
    if !attributes.is_null()
        && (matches!(unsafe { attributes.cast::<u32>().read_unaligned() }, 1..=23)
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
    if class == 7 { // JobObjectAssociateCompletionPortInformation
        if information.is_null() || length < 16 || job.completion.is_some() {
            return fail(87);
        }
        let [key, port] = unsafe { information.cast::<[usize; 2]>().read_unaligned() };
        let Some(completion) = JobNotifications::new(port, key) else {
            return fail(6);
        };
        for member in &job.children {
            completion.send(NEW_PROCESS, member.pid);
        }
        job.completion = Some(completion);
        return 1;
    }
    let has_children = !job.children.is_empty();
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
        if memory == 0 {
            return fail(87);
        }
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
    let mut candidate = [0u8; 144];
    let candidate = &mut candidate[..destination.len()];
    candidate.copy_from_slice(source);
    if class == 9 {
        // I/O and peak usage fields are read-only accounting data.
        candidate[64..112].fill(0);
        candidate[128..].fill(0);
    }
    if has_children {
        // The active limit governs future admissions; other live changes
        // could require reconfiguring a child already running.
        if class == 4 {
            if candidate != destination {
                return fail(50);
            }
        } else {
            let old_flags = u32::from_le_bytes(destination[16..20].try_into().unwrap());
            if (old_flags ^ flags) & !ACTIVE_PROCESS != 0
                || candidate[..16] != destination[..16]
                || candidate[20..40] != destination[20..40]
                || candidate[44..] != destination[44..]
            {
                return fail(50);
            }
        }
    }
    destination.copy_from_slice(candidate);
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
    if super::is_query_process_handle(process) {
        return fail(5);
    }
    if process == super::GetCurrentProcess() {
        return fail(5); // A running broker cannot be assigned a new containment policy.
    }
    let record = super::CHILD_EXIT_CODES.lock().unwrap().get(&process).cloned();
    let Some(record) = record else { return fail(6) };
    let Some(child) = record.child else { return fail(5) };
    match assign(handle, child, record.pid) {
        Ok(()) => 1,
        Err(error) => fail(error),
    }
}

fn assign(handle: usize, child: Arc<Mutex<super::ChildProcess>>, pid: u32) -> Result<(), u32> {
    let mut jobs = JOBS.lock().unwrap();
    let job = jobs.get_mut(&handle).ok_or(6u32)?;
    // Mead's post-launch jobs track explicit members. Descendants of a member
    // are already outside the job when silent breakaway is enabled.
    let mut supported = ACTIVE_PROCESS | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_CLOSE;
    if job.flags() & SILENT_BREAKAWAY_OK != 0 {
        supported |= BREAKAWAY_OK | SILENT_BREAKAWAY_OK;
    }
    if job.flags() & !supported != 0 || job.ui != [0; 4] {
        rt::log(format_args!(
            "AssignProcessToJobObject: job {handle:#x} requires launch-time limits, flags={:#x}, ui={:?}",
            job.flags(), job.ui
        ));
        return Err(50);
    }
    if job.children.iter().any(|member| Arc::ptr_eq(&member.child, &child))
        || (job.flags() & ACTIVE_PROCESS != 0 && job.children.len() >= job.active_limit() as usize)
    {
        return Err(5);
    }
    let mut running = child.lock().unwrap();
    if running.process.try_wait().map_err(|error| crate::storage::file_error(&error))?.is_some() {
        return Err(5);
    }
    job.add(child.clone(), pid);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::io_completion::{CreateIoCompletionPort, GetQueuedCompletionStatus};
    use std::ptr;

    #[test]
    fn terminate_job_preserves_the_requested_exit_code() {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let (child, ()) = launch(&[job], true, |_, _| {
            Ok((std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap(), ()))
        }).unwrap();
        assert_eq!(TerminateJobObject(job, 42), 1);
        let mut child = child.lock().unwrap();
        assert!(!child.process.wait().unwrap().success());
        assert_eq!(child.termination_code, Some(42));
        assert_eq!(close(job), Some(1));
    }

    #[test]
    fn assigns_a_running_child_to_a_kill_on_close_job() {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let mut limits = [0u8; 144];
        limits[16..20].copy_from_slice(&KILL_ON_CLOSE.to_le_bytes());
        assert_eq!(unsafe { SetInformationJobObject(job, 9, limits.as_ptr(), 144) }, 1);
        let (child, ()) = launch(&[], false, |_, _| {
            Ok((std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap(), ()))
        }).unwrap();
        let pid = child.lock().unwrap().process.id();
        let process = unsafe { crate::sync::CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let mut status = super::super::GuestProcess::new(pid, 259);
        status.child = Some(child.clone());
        super::super::CHILD_EXIT_CODES.lock().unwrap().insert(process, status);

        assert_eq!(AssignProcessToJobObject(job, process), 1);
        assert_eq!(AssignProcessToJobObject(job, process), 0);
        assert_eq!(close(job), Some(1));
        let mut child = child.lock().unwrap();
        assert!(!child.process.wait().unwrap().success());
        assert_eq!(child.termination_code, Some(1));
        assert_eq!(crate::storage::CloseHandle(process), 1);
    }

    #[test]
    fn job_port_reports_existing_child_and_exit() {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let port = CreateIoCompletionPort(usize::MAX, 0, 0, 0);
        assert_ne!(port, 0);
        let (child, ()) = launch(&[job], true, |_, _| {
            Ok((std::process::Command::new("/bin/true").spawn().unwrap(), ()))
        }).unwrap();
        let pid = child.lock().unwrap().process.id() as usize;
        let association = [42usize, port];
        assert_eq!(unsafe { SetInformationJobObject(job, 7, association.as_ptr().cast(), 16) }, 1);
        let receive = |message, process| {
            let (mut bytes, mut key, mut data) = (0, 0, 0);
            assert_eq!(unsafe { GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut data, 0) }, 1);
            assert_eq!((bytes, key, data), (message, 42, process));
        };
        receive(NEW_PROCESS, pid);
        assert!(child.lock().unwrap().process.wait().unwrap().success());
        child_exited(&child);
        receive(EXIT_PROCESS, pid);
        receive(ACTIVE_PROCESS_ZERO, 0);
        assert_eq!(close(job), Some(1));
        assert_eq!(crate::storage::CloseHandle(port), 1);
    }

    #[test]
    fn job_caps_admissions_and_kills_its_child_on_close() {
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        let mut limits = [0u8; 144];
        limits[16..20].copy_from_slice(
            &(ACTIVE_PROCESS | DIE_ON_UNHANDLED_EXCEPTION | KILL_ON_CLOSE).to_le_bytes(),
        );
        limits[40..44].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(unsafe { SetInformationJobObject(job, 9, limits.as_ptr(), 144) }, 1);
        let ui = 0xffu32.to_le_bytes();
        assert_eq!(unsafe { SetInformationJobObject(job, 4, ui.as_ptr(), 4) }, 1);
        let (child, ()) = launch(&[job], true, |limit, restrictions| {
            assert_eq!(limit, None);
            assert_eq!(restrictions, 0xff);
            Ok((std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap(), ()))
        }).unwrap();
        assert!(matches!(launch::<()>(&[job], true, |_, _| unreachable!()), Err(5)));
        limits[40..44].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(unsafe { SetInformationJobObject(job, 9, limits.as_ptr(), 144) }, 1);
        assert!(matches!(launch::<()>(&[job], true, |_, _| Err(2)), Err(2)));
        limits[40..44].fill(0);
        assert_eq!(unsafe { SetInformationJobObject(job, 9, limits.as_ptr(), 144) }, 1);
        assert!(matches!(child.lock().unwrap().process.try_wait(), Ok(None)));
        assert!(matches!(launch::<()>(&[job], true, |_, _| unreachable!()), Err(5)));
        assert_eq!(close(job), Some(1));
        let mut child = child.lock().unwrap();
        assert!(!child.process.wait().unwrap().success());
        assert_eq!(child.termination_code, Some(1));
    }

    #[test]
    fn empty_job_retains_limits_and_refuses_unenforced_assignment() {
        unsafe {
            let attributes = [0usize; 3];
            let job = CreateJobObjectW(attributes.as_ptr().cast(), ptr::null());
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
            assert_eq!(rt::guest_last_error(), 5);
            assert_eq!(close(job), Some(1));
        }
    }
}

pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(JOBS.lock().unwrap().keys().copied());
}
