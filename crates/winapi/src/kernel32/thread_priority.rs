use std::{io, sync::atomic::Ordering};

const PRIO_PROCESS: i32 = 0;
const THREAD_PRIORITY_ERROR_RETURN: i32 = i32::MAX;

unsafe extern "C" {
    fn getpriority(which: i32, who: u32) -> i32;
    fn setpriority(which: i32, who: u32, priority: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

pub(super) fn thread_id(handle: usize, access: u32) -> Result<u32, u32> {
    if handle == super::CURRENT_THREAD || handle == (-2isize) as usize {
        return Ok(super::GetCurrentThreadId());
    }
    let record = super::child_thread_handle(handle).ok_or(6u32)?;
    if record.access & access == 0 {
        return Err(5);
    }
    if record.thread.finished.load(Ordering::Acquire) {
        return Err(6);
    }
    Ok(record.thread.id)
}

fn host_error() -> u32 {
    match io::Error::last_os_error().raw_os_error() {
        Some(1 | 13) => 5, // EPERM or EACCES
        Some(3) => 6,      // ESRCH
        Some(22) => 87,    // EINVAL
        _ => 1,
    }
}

pub(super) fn host_nice(tid: u32) -> Result<i32, u32> {
    // A successful getpriority call can return -1.
    let nice = unsafe {
        __errno_location().write(0);
        getpriority(PRIO_PROCESS, tid)
    };
    if nice == -1 && unsafe { __errno_location().read() } != 0 {
        Err(host_error())
    } else {
        Ok(nice)
    }
}

pub(super) fn set_host_nice(tid: u32, nice: i32) -> Result<(), u32> {
    if unsafe { setpriority(PRIO_PROCESS, tid, nice) } == 0 {
        Ok(())
    } else {
        Err(host_error())
    }
}

pub(super) fn set(handle: usize, priority: i32) -> i32 {
    const SET_ACCESS: u32 = 0x0020 | 0x0400;
    let result = thread_id(handle, SET_ACCESS).and_then(|tid| {
        let nice = match priority {
            -15 => 19,
            -2 => 10,
            -1 => 5,
            0 => 0,
            1 => -5,
            2 => -10,
            15 => -20,
            _ => return Err(87),
        };
        set_host_nice(tid, nice)
    });
    if let Err(error) = result {
        mead_rt::set_guest_last_error(error);
        0
    } else {
        1
    }
}

pub(super) fn get(handle: usize) -> i32 {
    let result = thread_id(handle, super::THREAD_QUERY_ACCESS).and_then(|tid| {
        let nice = host_nice(tid)?;
        Ok(match nice {
            ..=-20 => 15,
            -19..=-8 => 2,
            -7..=-3 => 1,
            -2..=2 => 0,
            3..=7 => -1,
            8..=18 => -2,
            _ => -15,
        })
    });
    match result {
        Ok(priority) => priority,
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            THREAD_PRIORITY_ERROR_RETURN
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_priority_class_updates_linux_nice() {
        const CHILD: &str = "MEAD_TEST_PRIORITY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "kernel32::thread_priority::tests::process_priority_class_updates_linux_nice"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"), "{stdout}");
            return;
        }
        let process = super::super::GetCurrentProcess();
        let pid = super::super::GetCurrentProcessId();
        if host_nice(pid).unwrap() < 15 {
            assert_eq!(super::super::SetPriorityClass(process, 0x40), 1);
            assert_eq!(host_nice(pid), Ok(19));
            assert_eq!(super::super::GetPriorityClass(process), 0x40);
        }
    }

    #[test]
    fn thread_priority_updates_a_worker_scheduler_and_checks_access() {
        let (send, receive) = std::sync::mpsc::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let tid = super::super::GetCurrentThreadId();
            let handle = super::super::OpenThread(0x20 | 0x40, 0, tid);
            assert_ne!(handle, 0);
            send.send((tid, handle)).unwrap();
            wait.recv().unwrap();
        });
        let (tid, handle) = receive.recv().unwrap();
        let observed = super::super::OpenThread(0x40, 0, tid);
        assert_ne!(observed, 0);
        assert_eq!(super::super::SetThreadPriority(observed, -15), 0);
        assert_eq!(mead_rt::guest_last_error(), 5);
        assert_eq!(super::super::SetThreadPriority(handle, -15), 1);
        assert_eq!(unsafe { getpriority(PRIO_PROCESS, tid) }, 19);
        assert_eq!(super::super::GetThreadPriority(observed), -15);
        finish.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(super::super::GetThreadPriority(observed), i32::MAX);
        assert_eq!(mead_rt::guest_last_error(), 6);
        assert_eq!(crate::storage::CloseHandle(observed), 1);
        assert_eq!(crate::storage::CloseHandle(handle), 1);
    }
}
