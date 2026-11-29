//! File-backed state for events shared across guest processes.

use crate::linux_named_objects::NamedFile;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub(super) struct Event {
    file: NamedFile,
    pub(super) access: u32,
}

impl Event {
    pub(super) fn file_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.file.file)
    }

    pub(super) fn open(name: &str, initial: Option<(bool, bool)>, access: u32) -> io::Result<(Self, bool)> {
        let (file, created) = NamedFile::open(
            "event-",
            name,
            initial.map(|(manual, signaled)| {
                move |file: &File| file.write_all_at(&[u8::from(manual), u8::from(signaled)], 0)
            }),
        )?;
        Ok((Self { file, access }, created))
    }

    pub(super) fn set(&self, signaled: bool) -> io::Result<bool> {
        self.update(|[_, previous]| (Some(signaled), previous != 0))
    }

    pub(super) fn signaled(&self, consume: bool) -> bool {
        self.update(|[manual, signaled]| {
            let reset = (consume && manual == 0 && signaled != 0).then_some(false);
            (reset, signaled != 0)
        })
        .unwrap_or(false)
    }

    pub(super) fn snapshot(&self) -> io::Result<(bool, bool)> {
        self.update(|[manual, signaled]| (None, (manual != 0, signaled != 0)))
    }

    fn update<T>(&self, action: impl FnOnce([u8; 2]) -> (Option<bool>, T)) -> io::Result<T> {
        let file = &self.file.file;
        file.lock()?;
        let result: io::Result<T> = (|| {
            let mut state = [0; 2];
            file.read_exact_at(&mut state, 0)?;
            let (update, result) = action(state);
            if let Some(value) = update {
                file.write_all_at(&[u8::from(value)], 1)?;
            }
            Ok(result)
        })();
        let unlock = file.unlock();
        let result = result?;
        unlock.map(|()| result)
    }
}
