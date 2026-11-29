//! File-backed counts for semaphores opened by name.

use crate::linux_named_objects::NamedFile;
use std::{fs::File, io, os::unix::fs::FileExt};

pub(super) struct Semaphore {
    file: NamedFile,
    pub(super) access: u32,
}

impl Semaphore {
    pub(super) fn file_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.file.file)
    }

    pub(super) fn open(
        name: &str,
        initial: Option<(i32, i32)>,
        access: u32,
    ) -> io::Result<(Self, bool)> {
        let (file, created) = NamedFile::open(
            "semaphore-",
            name,
            initial.map(|(count, maximum)| {
                move |file: &File| {
                    let mut state = [0; 8];
                    state[..4].copy_from_slice(&count.to_le_bytes());
                    state[4..].copy_from_slice(&maximum.to_le_bytes());
                    file.write_all_at(&state, 0)
                }
            }),
        )?;
        Ok((Self { file, access }, created))
    }

    fn update<T>(&self, action: impl FnOnce(i32, i32) -> (Option<i32>, T)) -> Result<T, u32> {
        let file = &self.file.file;
        file.lock().map_err(|_| 31u32)?;
        let result = (|| {
            let mut state = [0; 8];
            file.read_exact_at(&mut state, 0)?;
            let count = i32::from_le_bytes(state[..4].try_into().unwrap());
            let maximum = i32::from_le_bytes(state[4..].try_into().unwrap());
            let (next, result) = action(count, maximum);
            if let Some(next) = next {
                file.write_all_at(&next.to_le_bytes(), 0)?;
            }
            Ok::<_, io::Error>(result)
        })();
        let unlock = file.unlock();
        let result = result.map_err(|_| 31u32)?;
        unlock.map(|()| result).map_err(|_| 31)
    }

    pub(super) fn query(&self) -> Result<(i32, i32), u32> {
        self.update(|count, maximum| (None, (count, maximum)))
    }

    pub(super) fn take(&self) -> bool {
        self.decrement().is_ok_and(|count| count >= 0)
    }

    pub(super) fn decrement(&self) -> Result<i32, u32> {
        self.update(|count, _| {
            if count > 0 {
                (Some(count - 1), count - 1)
            } else {
                (None, -1)
            }
        })
    }

    pub(super) fn release(&self, increment: i32) -> Result<i32, u32> {
        if self.access & 2 == 0 {
            return Err(5);
        }
        self.update(|count, maximum| {
            if increment > maximum - count {
                (None, Err(298))
            } else {
                (Some(count + increment), Ok(count))
            }
        })?
    }
}
