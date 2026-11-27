//! Anonymous guest pipes with independently owned read and write handles.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, LazyLock, Mutex,
};

enum End {
    Reader(io::PipeReader),
    Writer(io::PipeWriter),
}

struct PipeHandle {
    end: Arc<End>,
    flags: u32,
}

static HANDLES: LazyLock<Mutex<HashMap<usize, PipeHandle>>> = LazyLock::new(Default::default);
static NEXT: AtomicUsize = AtomicUsize::new(0x6200_0000);

pub unsafe extern "win64" fn CreatePipe(
    reader: *mut usize, writer: *mut usize, attributes: *const u8, _size: u32,
) -> i32 {
    let result = if reader.is_null() || writer.is_null() {
        Err(87)
    } else if attributes.is_null() {
        create(false)
    } else {
        let size = unsafe { attributes.cast::<u32>().read_unaligned() };
        if size < 24 {
            Err(87)
        } else if unsafe { attributes.add(8).cast::<usize>().read_unaligned() } != 0 {
            Err(50)
        } else {
            create(unsafe { attributes.add(16).cast::<i32>().read_unaligned() } != 0)
        }
    };
    match result {
        Ok((read_handle, write_handle)) => {
            unsafe {
                reader.write_unaligned(read_handle);
                writer.write_unaligned(write_handle);
            }
            1
        }
        Err(error) => {
            mead_rt::set_guest_last_error(error);
            0
        }
    }
}

pub fn create(inherit: bool) -> Result<(usize, usize), u32> {
    let (reader, writer) = io::pipe().map_err(|error| super::file_error(&error))?;
    let read_handle = NEXT.fetch_add(2, Ordering::Relaxed);
    let write_handle = read_handle + 1;
    let mut handles = HANDLES.lock().unwrap();
    for (handle, end) in [
        (read_handle, End::Reader(reader)),
        (write_handle, End::Writer(writer)),
    ] {
        handles.insert(
            handle,
            PipeHandle {
                end: Arc::new(end),
                flags: inherit.into(),
            },
        );
    }
    Ok((read_handle, write_handle))
}

fn get(handle: usize) -> Option<Arc<End>> {
    Some(HANDLES.lock().unwrap().get(&handle)?.end.clone())
}

pub fn close(handle: usize) -> Option<i32> {
    let mut handles = HANDLES.lock().unwrap();
    if handles.get(&handle)?.flags & 2 != 0 {
        mead_rt::set_guest_last_error(6);
        return Some(0);
    }
    handles.remove(&handle);
    Some(1)
}

pub fn set_flags(handle: usize, mask: u32, flags: u32) -> Result<(), u32> {
    if mask & !3 != 0 {
        return Err(87);
    }
    let mut handles = HANDLES.lock().unwrap();
    let pipe = handles.get_mut(&handle).ok_or(6u32)?;
    pipe.flags = (pipe.flags & !mask) | (flags & mask);
    Ok(())
}

pub(crate) fn duplicate(handle: usize) -> Option<usize> {
    let mut handles = HANDLES.lock().unwrap();
    let end = handles.get(&handle)?.end.clone();
    let duplicate = NEXT.fetch_add(1, Ordering::Relaxed);
    handles.insert(duplicate, PipeHandle { end, flags: 0 });
    Some(duplicate)
}

pub fn flags(handle: usize) -> Option<u32> {
    HANDLES.lock().unwrap().get(&handle).map(|pipe| pipe.flags)
}

pub fn read(handle: usize, buffer: &mut [u8]) -> Option<Result<usize, u32>> {
    let end = get(handle)?;
    Some(match end.as_ref() {
        End::Reader(reader) => match (&mut &*reader).read(buffer) {
            Ok(0) if !buffer.is_empty() => Err(109),
            Ok(count) => Ok(count),
            Err(error) => Err(super::file_error(&error)),
        },
        End::Writer(_) => Err(5),
    })
}

#[cfg(target_os = "linux")]
pub(super) fn peek(handle: usize, output: &mut [u8]) -> Option<Result<(usize, usize), u32>> {
    use std::os::fd::AsRawFd;
    let end = get(handle)?;
    let End::Reader(source) = end.as_ref() else { return Some(Err(5)); };
    Some((|| {
        let available = super::named_pipe::available_bytes(source.as_raw_fd())?;
        let requested = available.min(output.len());
        if requested == 0 {
            return Ok((0, available));
        }
        let (mut reader, writer) = io::pipe()?;
        let count = unsafe { libc::tee(source.as_raw_fd(), writer.as_raw_fd(), requested, libc::SPLICE_F_NONBLOCK) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                return Ok((0, available));
            }
            return Err(error);
        }
        let count = count as usize;
        reader.read_exact(&mut output[..count])?;
        Ok((count, available))
    })().map_err(|error| super::file_error(&error)))
}

pub fn write(handle: usize, buffer: &[u8]) -> Option<Result<usize, u32>> {
    let end = get(handle)?;
    Some(match end.as_ref() {
        End::Writer(writer) => (&mut &*writer)
            .write_all(buffer)
            .map(|()| buffer.len())
            .map_err(|error| {
                if error.kind() == io::ErrorKind::BrokenPipe {
                    109
                } else {
                    super::file_error(&error)
                }
            }),
        End::Reader(_) => Err(5),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_transfers_bytes_and_signals_writer_close() {
        let (mut reader, mut writer) = (0, 0);
        let attributes = [24usize, 0, 1];
        assert_eq!(unsafe { CreatePipe(&mut reader, &mut writer, attributes.as_ptr().cast(), 0) }, 1);
        assert_eq!(flags(reader), Some(1));
        assert_eq!(super::super::GetFileType(writer), 3);
        assert_eq!(write(writer, b"abc"), Some(Ok(3)));
        let mut output = [0; 4];
        assert_eq!(read(reader, &mut output), Some(Ok(3)));
        assert_eq!(&output[..3], b"abc");
        assert_eq!(set_flags(writer, 2, 2), Ok(()));
        assert_eq!(close(writer), Some(0));
        assert_eq!(set_flags(writer, 2, 0), Ok(()));
        assert_eq!(close(writer), Some(1));
        assert_eq!(read(reader, &mut output), Some(Err(109)));
        assert_eq!(close(reader), Some(1));
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn append_handles(handles: &mut Vec<usize>) {
    handles.extend(HANDLES.lock().unwrap().keys().copied());
}
