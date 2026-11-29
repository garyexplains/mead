//! Console input records synthesized from Linux terminal input.

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io,
        sync::{Mutex, MutexGuard},
    };

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Record {
        kind: u16,
        padding: u16,
        key_down: i32,
        repeats: u16,
        virtual_key: u16,
        scan_code: u16,
        character: u16,
        controls: u32,
    }

    const _: () = assert!(std::mem::size_of::<Record>() == 20);

    static PENDING: Mutex<std::collections::VecDeque<Record>> =
        Mutex::new(std::collections::VecDeque::new());
    static AVAILABLE: std::sync::LazyLock<Option<crate::linux_wake::Wake>> =
        std::sync::LazyLock::new(|| crate::linux_wake::Wake::new().ok());

    fn key_records(unit: u16) -> [Record; 2] {
        let (character, virtual_key, controls) = match unit {
            8 | 127 => (8, 8, 0),
            9 => (9, 9, 0),
            10 | 13 => (13, 13, 0),
            27 => (27, 27, 0),
            1..=26 => (unit, unit + 64, 8), // LEFT_CTRL_PRESSED
            32 | 48..=57 | 65..=90 => (unit, unit, 0),
            97..=122 => (unit, unit - 32, 0),
            _ => (unit, 0, 0),
        };
        let record = Record {
            kind: 1,
            padding: 0,
            key_down: 1,
            repeats: 1,
            virtual_key,
            scan_code: 0,
            character,
            controls,
        };
        [
            record,
            Record {
                key_down: 0,
                ..record
            },
        ]
    }

    pub(crate) fn flush() {
        PENDING.lock().unwrap().clear();
    }

    pub(crate) fn take_text(output: &mut std::collections::VecDeque<u16>, line_mode: bool) -> bool {
        let mut pending = PENDING.lock().unwrap();
        while let Some(record) = pending.pop_front() {
            if record.kind != 1 || record.key_down == 0 || record.character == 0 {
                continue;
            }
            for _ in 0..record.repeats {
                match record.character {
                    13 if line_mode => {
                        output.extend([13, 10]);
                        return true;
                    }
                    8 if line_mode => {
                        output.pop_back();
                    }
                    character => output.push_back(character),
                }
            }
            if !line_mode
                && output
                    .back()
                    .is_some_and(|unit| !(0xd800..=0xdbff).contains(unit))
            {
                return true;
            }
        }
        false
    }

    fn valid_input(handle: usize) -> bool {
        super::super::console_mode_slot(handle).is_some_and(|(input, _)| input)
    }

    fn queue_terminal_input(
        pending: &mut std::collections::VecDeque<Record>,
        input: &mut impl io::BufRead,
        limit: usize,
    ) -> io::Result<()> {
        while pending.len() < limit {
            let units = super::super::read_console_text(input, false)?;
            if units.is_empty() {
                break;
            }
            for unit in units {
                pending.extend(key_records(unit));
            }
        }
        Ok(())
    }

    pub(super) unsafe fn read(
        handle: usize,
        buffer: *mut u8,
        count: u32,
        out: *mut u32,
        ansi: bool,
        peek: bool,
    ) -> i32 {
        unsafe {
            query(handle, out, |pending, stdin| {
                if buffer.is_null() || (count == 0 && !peek) {
                    return Err(87);
                }
                let limit = count as usize;
                let mut pending = fill_terminal(pending, stdin, limit, !peek)?;
                let written = pending.len().min(limit);
                for (index, mut record) in pending.iter().take(written).copied().enumerate() {
                    if ansi && record.kind == 1 {
                        let text = String::from_utf16_lossy(&[record.character]);
                        record.character =
                            super::super::encode_console_text(&text, super::super::GetConsoleCP())
                                .first()
                                .copied()
                                .unwrap_or(0)
                                .into();
                    }
                    buffer.cast::<Record>().add(index).write_unaligned(record);
                }
                if !peek {
                    pending.drain(..written);
                }
                Ok(written as u32)
            })
        }
    }

    fn fill_terminal<'a>(
        mut pending: MutexGuard<'a, std::collections::VecDeque<Record>>,
        input: &mut impl io::BufRead,
        limit: usize,
        block: bool,
    ) -> Result<MutexGuard<'a, std::collections::VecDeque<Record>>, u32> {
        use super::super::{CONSOLE_INPUT_MODE, ConsoleTerminalMode};
        use std::sync::atomic::Ordering::Relaxed;
        if pending.len() >= limit {
            return Ok(pending);
        }
        let mode = CONSOLE_INPUT_MODE.load(Relaxed) & !6;
        let fd = libc::STDIN_FILENO;
        let file_error = |error| crate::storage::file_error(&error);
        let _mode = ConsoleTerminalMode::with_read_limits(fd, mode, 0, 0).map_err(file_error)?;
        loop {
            queue_terminal_input(&mut pending, input, limit).map_err(file_error)?;
            if !block || !pending.is_empty() {
                return Ok(pending);
            }
            let mut terminal = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut terminal, 1, 0) } > 0
                && terminal.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
            {
                return Ok(pending);
            }
            let wake = AVAILABLE.as_ref().ok_or(8u32)?;
            // Clear under the input lock so a concurrent injection cannot
            // arrive between the queue check and preparing to wait.
            wake.clear();
            drop(pending);
            wake.wait(fd, libc::POLLIN).map_err(file_error)?;
            pending = PENDING.lock().unwrap();
        }
    }

    pub(super) unsafe fn write(
        handle: usize,
        buffer: *const u8,
        count: u32,
        out: *mut u32,
        ansi: bool,
    ) -> i32 {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
        if !valid_input(handle) {
            mead_rt::set_guest_last_error(6);
            return 0;
        }
        if out.is_null() || (count != 0 && buffer.is_null()) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        if count == 0 {
            return 1;
        }
        let page = super::super::GetConsoleCP();
        let mut pending = PENDING.lock().unwrap();
        pending.extend((0..count as usize).map(|index| {
            let mut record = unsafe { buffer.cast::<Record>().add(index).read_unaligned() };
            if ansi && record.kind == 1 {
                let bytes = [record.character as u8];
                record.character = super::super::decode_console_text(&bytes, page)
                    .encode_utf16()
                    .next()
                    .unwrap_or(0);
            }
            record
        }));
        unsafe { out.write_unaligned(count) };
        if let Some(wake) = AVAILABLE.as_ref() { wake.signal(); }
        1
    }

    unsafe fn query(
        handle: usize,
        out: *mut u32,
        operation: impl FnOnce(
            MutexGuard<'_, std::collections::VecDeque<Record>>,
            &mut io::StdinLock<'_>,
        ) -> Result<u32, u32>,
    ) -> i32 {
        if !out.is_null() {
            unsafe { out.write_unaligned(0) };
        }
        if !valid_input(handle) {
            mead_rt::set_guest_last_error(6);
            return 0;
        }
        if out.is_null() {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        let mut stdin = io::stdin().lock();
        let pending = PENDING.lock().unwrap();
        match operation(pending, &mut stdin) {
            Ok(written) => {
                unsafe { out.write_unaligned(written) };
                1
            }
            Err(error) => {
                mead_rt::set_guest_last_error(error);
                0
            }
        }
    }

    pub(super) unsafe fn count(handle: usize, out: *mut u32) -> i32 {
        unsafe {
            query(handle, out, |pending, stdin| {
                let pending = fill_terminal(pending, stdin, u32::MAX as usize, false)?;
                Ok(pending.len().min(u32::MAX as usize) as u32)
            })
        }
    }

    #[test]
    fn peek_counts_records_without_consuming_them() {
        const CHILD: &str = "MEAD_TEST_CONSOLE_PEEK";
        if std::env::var_os(CHILD).is_none() {
            use std::{
                io::Write,
                os::fd::{FromRawFd, OwnedFd},
            };
            let (mut master, mut slave) = (-1, -1);
            assert_eq!(
                unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                },
                0
            );
            let mut terminal = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(master) });
            let input = unsafe { OwnedFd::from_raw_fd(slave) };
            let _mode = super::super::ConsoleTerminalMode::apply(slave, 0).unwrap();
            terminal.write_all(b"a").unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "kernel32::console_input::linux::peek_counts_records_without_consuming_them",
                ])
                .env(CHILD, "1")
                .stdin(std::process::Stdio::from(input.try_clone().unwrap()))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let handle = mead_console::HSTD_INPUT;
        let mut events = 0;
        let mut buffer = [key_records(0)[0]; 2];
        let address = buffer.as_mut_ptr().cast();
        unsafe {
            assert_eq!(super::PeekConsoleInputW(handle, address, 2, &mut events), 1);
            assert_eq!(events, 2);
            assert_eq!(buffer, key_records(b'a'.into()));
            assert_eq!(super::GetNumberOfConsoleInputEvents(handle, &mut events), 1);
            assert_eq!(events, 2);
            assert_eq!(super::ReadConsoleInputW(handle, address, 2, &mut events), 1);
            assert_eq!(events, 2);
            assert_eq!(super::PeekConsoleInputW(handle, address, 2, &mut events), 1);
            assert_eq!(events, 0);
            let injected = key_records(b'Z'.into());
            let writer = std::thread::spawn(move || {
                let mut written = 0;
                assert_eq!(
                    super::WriteConsoleInputW(handle, injected.as_ptr().cast(), 2, &mut written),
                    1
                );
                assert_eq!(written, 2);
            });
            assert_eq!(super::ReadConsoleInputW(handle, address, 2, &mut events), 1);
            assert_eq!(events, 2);
            assert_eq!(buffer, injected);
            writer.join().unwrap();
            let records = [key_records(b'b'.into())[0], key_records(13)[0]];
            assert_eq!(
                super::WriteConsoleInputW(handle, records.as_ptr().cast(), 2, &mut events),
                1
            );
            assert_eq!(super::PeekConsoleInputW(handle, address, 2, &mut events), 1);
            assert_eq!(events, 2);
            let mut text = [0u16; 3];
            assert_eq!(
                super::super::ReadConsoleW(
                    handle,
                    text.as_mut_ptr(),
                    3,
                    &mut events,
                    std::ptr::null(),
                ),
                1
            );
            assert_eq!(events, 3);
            assert_eq!(text, [b'b'.into(), 13, 10]);
            let records = [key_records('é' as u16)[0], key_records(13)[0]];
            assert_eq!(
                super::WriteConsoleInputW(handle, records.as_ptr().cast(), 2, &mut events),
                1
            );
            let mut first = [0u8; 1];
            assert_eq!(
                crate::storage::ReadFile(
                    handle,
                    first.as_mut_ptr(),
                    1,
                    &mut events,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_eq!(events, 1);
            assert_eq!(first, [0xc3]);
            let mut rest = [0u8; 3];
            assert_eq!(
                crate::storage::ReadFile(
                    handle,
                    rest.as_mut_ptr(),
                    3,
                    &mut events,
                    std::ptr::null_mut()
                ),
                1
            );
            assert_eq!(events, 3);
            assert_eq!(rest, [0xa9, 13, 10]);
            assert_eq!(
                super::WriteConsoleInputW(handle, records.as_ptr().cast(), 2, &mut events),
                1
            );
            let mut ansi = [0u8; 4];
            assert_eq!(
                super::super::ReadConsoleA(
                    handle,
                    ansi.as_mut_ptr(),
                    4,
                    &mut events,
                    std::ptr::null(),
                ),
                1
            );
            assert_eq!(events, 4);
            assert_eq!(&ansi, "é\r\n".as_bytes());
            assert_eq!(super::super::SetConsoleCP(1252), 1);
            assert_eq!(super::super::GetConsoleCP(), 1252);
            assert_eq!(super::super::SetConsoleCP(0), 0);
            assert_eq!(super::super::GetConsoleCP(), 1252);
            assert_eq!(
                super::WriteConsoleInputW(handle, records.as_ptr().cast(), 2, &mut events),
                1
            );
            assert_eq!(
                super::super::ReadConsoleA(
                    handle,
                    ansi.as_mut_ptr(),
                    4,
                    &mut events,
                    std::ptr::null(),
                ),
                1
            );
            assert_eq!(events, 3);
            assert_eq!(&ansi[..3], &[0xe9, 13, 10]);
            assert_eq!(super::super::SetConsoleCP(437), 1);
            assert_eq!(
                super::WriteConsoleInputW(handle, records.as_ptr().cast(), 2, &mut events),
                1
            );
            assert_eq!(
                super::super::ReadConsoleA(
                    handle,
                    ansi.as_mut_ptr(),
                    4,
                    &mut events,
                    std::ptr::null(),
                ),
                1
            );
            assert_eq!(events, 3);
            assert_eq!(&ansi[..3], &[0x82, 13, 10]);
            assert_eq!(super::super::SetConsoleCP(65001), 1);
            assert_eq!(super::GetNumberOfConsoleInputEvents(handle, &mut events), 1);
            assert_eq!(events, 0);
        }
    }

    #[test]
    fn unprocessed_ctrl_c_produces_key_records() {
        use std::os::fd::{FromRawFd, OwnedFd};

        let (mut master, mut slave) = (-1, -1);
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let slave_fd = slave;
        let slave = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(slave) });
        let _mode = super::super::ConsoleTerminalMode::with_timeout(slave_fd, 0, 1).unwrap();
        let mut input = io::BufReader::new(&slave);
        use std::io::Write;
        std::fs::File::from(master.try_clone().unwrap())
            .write_all(&[3])
            .unwrap();
        let units = super::super::read_console_text(&mut input, false).unwrap();
        assert_eq!(units, [3]);
        let [pressed, released] = key_records(units[0]);
        assert_eq!(
            (
                pressed.key_down,
                pressed.virtual_key,
                pressed.character,
                pressed.controls
            ),
            (1, 0x43, 3, 8)
        );
        assert_eq!(
            released,
            Record {
                key_down: 0,
                ..pressed
            }
        );
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{flush, take_text};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "WriteConsoleInputW"]
    fn host_write_w(handle: usize, buffer: *const u8, count: u32, out: *mut u32) -> i32;
    #[link_name = "WriteConsoleInputA"]
    fn host_write_a(handle: usize, buffer: *const u8, count: u32, out: *mut u32) -> i32;
    #[link_name = "PeekConsoleInputW"]
    fn host_peek_w(handle: usize, buffer: *mut u8, count: u32, out: *mut u32) -> i32;
    #[link_name = "PeekConsoleInputA"]
    fn host_peek_a(handle: usize, buffer: *mut u8, count: u32, out: *mut u32) -> i32;
    #[link_name = "GetNumberOfConsoleInputEvents"]
    fn host_count(handle: usize, count: *mut u32) -> i32;
    #[link_name = "ReadConsoleInputW"]
    fn host_read_w(handle: usize, buffer: *mut u8, count: u32, out: *mut u32) -> i32;
    #[link_name = "ReadConsoleInputA"]
    fn host_read_a(handle: usize, buffer: *mut u8, count: u32, out: *mut u32) -> i32;
}

macro_rules! read_input {
    ($name:ident, $host:ident, $ansi:literal, $peek:literal) => {
        pub unsafe extern "win64" fn $name(
            handle: usize,
            buffer: *mut u8,
            count: u32,
            out: *mut u32,
        ) -> i32 {
            #[cfg(target_os = "linux")]
            return unsafe { linux::read(handle, buffer, count, out, $ansi, $peek) };
            #[cfg(windows)]
            return unsafe { $host(handle, buffer, count, out) };
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (handle, buffer, count, out);
                mead_rt::set_guest_last_error(50);
                0
            }
        }
    };
}

read_input!(ReadConsoleInputW, host_read_w, false, false);
read_input!(ReadConsoleInputA, host_read_a, true, false);
read_input!(PeekConsoleInputW, host_peek_w, false, true);
read_input!(PeekConsoleInputA, host_peek_a, true, true);

macro_rules! write_input {
    ($name:ident, $host:ident, $ansi:literal) => {
        pub unsafe extern "win64" fn $name(
            handle: usize,
            buffer: *const u8,
            count: u32,
            out: *mut u32,
        ) -> i32 {
            #[cfg(target_os = "linux")]
            return unsafe { linux::write(handle, buffer, count, out, $ansi) };
            #[cfg(windows)]
            return unsafe { $host(handle, buffer, count, out) };
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (handle, buffer, count, out);
                mead_rt::set_guest_last_error(50);
                0
            }
        }
    };
}

write_input!(WriteConsoleInputW, host_write_w, false);
write_input!(WriteConsoleInputA, host_write_a, true);

pub unsafe extern "win64" fn GetNumberOfConsoleInputEvents(handle: usize, out: *mut u32) -> i32 {
    #[cfg(target_os = "linux")]
    return unsafe { linux::count(handle, out) };
    #[cfg(windows)]
    return unsafe { host_count(handle, out) };
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (handle, out);
        mead_rt::set_guest_last_error(50);
        0
    }
}
