//! Console control callbacks for Mead's interactive guest process.

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io::{self, Read},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicI32, Ordering},
        },
    };

    type Callback = Arc<dyn Fn(u32) -> bool + Send + Sync>;

    struct Handlers {
        ignore_interrupt: bool,
        callbacks: Vec<(usize, Callback)>,
    }

    static HANDLERS: Mutex<Handlers> = Mutex::new(Handlers {
        ignore_interrupt: false,
        callbacks: Vec::new(),
    });

    static SIGNAL_WRITER: AtomicI32 = AtomicI32::new(-1);
    static TERMINAL_BRIDGE: OnceLock<Result<OwnedFd, u32>> = OnceLock::new();

    extern "C" fn relay_interrupt(_: libc::c_int) {
        let fd = SIGNAL_WRITER.load(Ordering::Relaxed);
        if fd >= 0 {
            let byte = 0u8;
            unsafe {
                let errno = libc::__errno_location();
                let saved = *errno;
                // Keep guest code and lock acquisition off the interrupted thread.
                libc::write(fd, std::ptr::from_ref(&byte).cast(), 1);
                *errno = saved;
            }
        }
    }

    fn start_terminal_bridge() -> io::Result<OwnedFd> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let fd = writer.as_raw_fd();
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
            return Err(io::Error::last_os_error());
        }
        std::thread::Builder::new()
            .name("mead-console-control".into())
            .spawn(move || {
                let mut input = std::fs::File::from(reader);
                let mut events = [0u8; 32];
                loop {
                    match input.read(&mut events) {
                        Ok(0) => break,
                        Ok(count) => {
                            for _ in 0..count {
                                if generate(0, 0) == 0 {
                                    super::super::ExitProcess(0xc000_013a);
                                }
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })?;
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = relay_interrupt as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        SIGNAL_WRITER.store(fd, Ordering::Relaxed);
        if unsafe { libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) } != 0 {
            SIGNAL_WRITER.store(-1, Ordering::Relaxed);
            return Err(io::Error::last_os_error());
        }
        Ok(writer)
    }

    #[cfg(test)]
    fn register(
        address: usize,
        add: bool,
        callback: impl Fn(u32) -> bool + Send + Sync + 'static,
    ) -> i32 {
        register_inner(address, add, false, callback)
    }

    pub(super) fn register_with_terminal(
        address: usize,
        add: bool,
        callback: impl Fn(u32) -> bool + Send + Sync + 'static,
    ) -> i32 {
        register_inner(address, add, true, callback)
    }

    fn register_inner(
        address: usize,
        add: bool,
        use_terminal: bool,
        callback: impl Fn(u32) -> bool + Send + Sync + 'static,
    ) -> i32 {
        let mut state = HANDLERS.lock().unwrap();
        if use_terminal && add {
            if let Err(error) =
                TERMINAL_BRIDGE.get_or_init(|| start_terminal_bridge().map_err(|_| 8))
            {
                mead_rt::set_guest_last_error(*error);
                return 0;
            }
        }
        if address == 0 {
            state.ignore_interrupt = add;
        } else if add {
            state.callbacks.push((address, Arc::new(callback)));
        } else if let Some(index) = state.callbacks.iter().rposition(|(key, _)| *key == address) {
            state.callbacks.remove(index);
        } else {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        1
    }

    extern "win64" fn deliver(event: usize) -> u32 {
        let callbacks = {
            let state = HANDLERS.lock().unwrap();
            if event == 0 && state.ignore_interrupt {
                return 0;
            }
            state
                .callbacks
                .iter()
                .rev()
                .map(|(_, callback)| Arc::clone(callback))
                .collect::<Vec<_>>()
        };
        if !callbacks.iter().any(|callback| callback(event as u32)) {
            super::super::ExitProcess(0xc000_013a); // STATUS_CONTROL_C_EXIT
        }
        0
    }

    pub(super) fn ignores_interrupt() -> bool {
        HANDLERS.lock().unwrap().ignore_interrupt
    }

    pub(super) fn generate(event: u32, group: u32) -> i32 {
        if event > 1 || (event == 1 && group != 0) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        if event == 0 && (group != 0 || ignores_interrupt()) {
            return 1;
        }
        unsafe { super::super::QueueUserWorkItem(deliver as *const () as usize, event as usize, 0) }
    }

    #[test]
    fn sigint_runs_console_handler_on_guest_worker() {
        const CHILD: &str = "MEAD_TEST_TERMINAL_CTRL_C";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "kernel32::console_control::linux::sigint_runs_console_handler_on_guest_worker",
                ])
                .env(CHILD, "1")
                .env(super::IGNORE_CTRL_C, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        super::initialize_inherited_console_control();
        assert!(ignores_interrupt());
        // A child can clear its inherited ignore flag through the same API.
        assert_eq!(generate(0, 0), 1);
        let (send, receive) = std::sync::mpsc::channel();
        let caller = std::thread::current().id();
        assert_eq!(
            register_with_terminal(1, true, move |event| {
                send.send((event, std::thread::current().id())).unwrap();
                true
            }),
            1
        );
        assert_eq!(super::SetConsoleCtrlHandler(0, 0), 1);
        assert!(!ignores_interrupt());
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        let (event, worker) = receive
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        assert_eq!(event, 0);
        assert_ne!(worker, caller);
    }

    #[test]
    fn dispatch_uses_reverse_registration_order_and_stops_on_success() {
        let (send, receive) = std::sync::mpsc::channel();
        assert_eq!(
            register(1, true, |_| panic!(
                "handled event reached an older handler"
            )),
            1
        );
        let older = send.clone();
        assert_eq!(
            register(2, true, move |event| {
                older.send((2, event)).unwrap();
                true
            }),
            1
        );
        assert_eq!(
            register(3, true, move |event| {
                send.send((3, event)).unwrap();
                false
            }),
            1
        );
        assert_eq!(register(0, true, |_| false), 1);
        assert_eq!(deliver(0), 0);
        assert!(receive.try_recv().is_err());
        assert_eq!(generate(1, 0), 1);
        let timeout = std::time::Duration::from_secs(3);
        assert_eq!(receive.recv_timeout(timeout).unwrap(), (3, 1));
        assert_eq!(receive.recv_timeout(timeout).unwrap(), (2, 1));
        for address in [0, 1, 2, 3] {
            assert_eq!(register(address, false, |_| false), 1);
        }
        assert_eq!(register(3, false, |_| false), 0);
    }
}

#[cfg(target_os = "linux")]
pub fn register_console_control_callback(
    address: usize,
    add: bool,
    callback: impl Fn(u32) -> bool + Send + Sync + 'static,
) -> i32 {
    linux::register_with_terminal(address, add, callback)
}

#[cfg(target_os = "linux")]
const IGNORE_CTRL_C: &str = "MEAD_CONSOLE_IGNORE_CTRL_C";

#[cfg(target_os = "linux")]
fn child_ignores_interrupt(flags: u32, inherited: bool) -> bool {
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    flags & (DETACHED_PROCESS | CREATE_NEW_CONSOLE) == 0
        && (inherited || flags & CREATE_NEW_PROCESS_GROUP != 0)
}

#[cfg(target_os = "linux")]
pub(super) fn inherit(command: &mut std::process::Command, flags: u32) {
    if child_ignores_interrupt(flags, linux::ignores_interrupt()) {
        command.env(IGNORE_CTRL_C, "1");
    } else {
        command.env_remove(IGNORE_CTRL_C);
    }
}

#[cfg(target_os = "linux")]
pub fn initialize_inherited_console_control() {
    if std::env::var_os(IGNORE_CTRL_C).is_some_and(|value| value == "1") {
        register_console_control_callback(0, true, |_| false);
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn child_console_interrupt_mode_respects_creation_flags() {
    assert!(!child_ignores_interrupt(0, false));
    assert!(child_ignores_interrupt(0, true));
    assert!(child_ignores_interrupt(0x200, false));
    assert!(!child_ignores_interrupt(0x210, true));
    assert!(!child_ignores_interrupt(8, true));
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "SetConsoleCtrlHandler"]
    fn host_set_handler(handler: usize, add: i32) -> i32;
    #[link_name = "GenerateConsoleCtrlEvent"]
    fn host_generate(event: u32, group: u32) -> i32;
}

pub extern "win64" fn SetConsoleCtrlHandler(handler: usize, add: i32) -> i32 {
    #[cfg(windows)]
    return unsafe { host_set_handler(handler, add) };
    #[cfg(target_os = "linux")]
    {
        register_console_control_callback(handler, add != 0, move |event| {
            let callback: unsafe extern "win64" fn(u32) -> i32 =
                unsafe { std::mem::transmute(handler) };
            unsafe { callback(event) != 0 }
        })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (handler, add);
        mead_rt::set_guest_last_error(50);
        0
    }
}

pub extern "win64" fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32 {
    #[cfg(windows)]
    return unsafe { host_generate(event, group) };
    #[cfg(target_os = "linux")]
    return linux::generate(event, group);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (event, group);
        mead_rt::set_guest_last_error(50);
        0
    }
}
