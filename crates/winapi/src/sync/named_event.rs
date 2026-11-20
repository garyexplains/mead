//! File-backed state for events shared across guest processes.

use crate::linux_named_objects::NamedFile;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub(super) struct Event {
    file: NamedFile,
}

impl Event {
    pub(super) fn open(name: &str, initial: Option<(bool, bool)>) -> io::Result<(Self, bool)> {
        let (file, created) = NamedFile::open(
            "event-",
            name,
            initial.map(|(manual, signaled)| {
                move |file: &File| file.write_all_at(&[u8::from(manual), u8::from(signaled)], 0)
            }),
        )?;
        Ok((Self { file }, created))
    }

    pub(super) fn set(&self, signaled: bool) -> bool {
        self.update(|_| (Some(signaled), true)).unwrap_or(false)
    }

    pub(super) fn signaled(&self, consume: bool) -> bool {
        self.update(|[manual, signaled]| {
            let reset = (consume && manual == 0 && signaled != 0).then_some(false);
            (reset, signaled != 0)
        })
        .unwrap_or(false)
    }

    fn update(&self, action: impl FnOnce([u8; 2]) -> (Option<bool>, bool)) -> io::Result<bool> {
        let file = &self.file.file;
        file.lock()?;
        let result: io::Result<bool> = (|| {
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
