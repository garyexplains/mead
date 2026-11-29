//! Cabinet File Decompression Interface for 32-bit guests.

use super::{ExecutableMapping, Runtime};
use std::ffi::CStr;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::sync::Arc;

const FAILURE: u32 = u32::MAX;
const CABINET_NOT_FOUND: u32 = 1;
const NOT_A_CABINET: u32 = 2;
const UNKNOWN_CABINET_VERSION: u32 = 3;
const CORRUPT_CABINET: u32 = 4;
const ALLOC_FAIL: u32 = 5;
const BAD_COMPRESSION: u32 = 6;
const TARGET_FILE: u32 = 8;
const USER_ABORT: u32 = 11;
const BUFFER_SIZE: usize = 32 * 1024;

pub const EXPORTS: &[(u32, &str)] = &[
    (20, "FDICreate"),
    (21, "FDIIsCabinet"),
    (22, "FDICopy"),
    (23, "FDIDestroy"),
];

#[derive(Clone, Copy)]
pub struct Fdi {
    free: u32,
    open: u32,
    read: u32,
    write: u32,
    close: u32,
    seek: u32,
    error: u32,
}

impl Fdi {
    fn set_error(self, operation: u32, kind: u32) {
        if self.error != 0 {
            unsafe {
                (self.error as *mut [u32; 3]).write_unaligned([
                    operation,
                    kind,
                    u32::from(operation != 0),
                ])
            };
        }
    }
}

fn callback(runtime: &Arc<Runtime>, address: u32, args: &[u32]) -> io::Result<u32> {
    runtime.call_guest(address, args).map_err(|error| {
        runtime.report_error(error);
        io::Error::other("Cabinet callback failed")
    })
}

struct GuestFile<'a> {
    runtime: &'a Arc<Runtime>,
    fdi: Fdi,
    handle: u32,
    scratch: ExecutableMapping,
}

impl Read for GuestFile<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = out.len().min(BUFFER_SIZE);
        if count == 0 {
            return Ok(0);
        }
        let length = callback(
            self.runtime,
            self.fdi.read,
            &[self.handle, self.scratch.base() as u32, count as u32],
        )? as usize;
        if length > count {
            return Err(io::Error::other("Cabinet read callback failed"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(self.scratch.as_mut_ptr(), length) };
        out[..length].copy_from_slice(bytes);
        Ok(length)
    }
}

impl Seek for GuestFile<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let (offset, origin) = match position {
            SeekFrom::Start(offset) => (i32::try_from(offset), 0),
            SeekFrom::Current(offset) => (i32::try_from(offset), 1),
            SeekFrom::End(offset) => (i32::try_from(offset), 2),
        };
        let offset = offset.map_err(|_| io::Error::other("Cabinet seek offset out of range"))?;
        let result = callback(
            self.runtime,
            self.fdi.seek,
            &[self.handle, offset as u32, origin],
        )?;
        if result == FAILURE {
            Err(io::Error::other("Cabinet seek failed"))
        } else {
            Ok(u64::from(result))
        }
    }
}

struct Header {
    size: u32,
    folders: u16,
    files: u16,
    flags: u16,
    set: u16,
    index: u16,
}

fn header(file: &mut GuestFile<'_>) -> Result<Header, u32> {
    let mut bytes = [0u8; 36];
    file.read_exact(&mut bytes).map_err(|_| NOT_A_CABINET)?;
    if &bytes[..4] != b"MSCF" {
        return Err(NOT_A_CABINET);
    }
    if !matches!((bytes[25], bytes[24]), (1, 0..=3)) {
        return Err(UNKNOWN_CABINET_VERSION);
    }
    let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if !(36..=i32::MAX as u32).contains(&size) {
        return Err(CORRUPT_CABINET);
    }
    let word = |offset| u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap());
    Ok(Header {
        size,
        folders: word(26),
        files: word(28),
        flags: word(30),
        set: word(32),
        index: word(34),
    })
}

#[repr(C)]
#[derive(Default)]
struct Notification {
    size: u32,
    name: u32,
    disk: u32,
    path: u32,
    user: u32,
    handle: u32,
    date: u16,
    time: u16,
    attributes: u16,
    set: u16,
    cabinet: u16,
    folder: u16,
    error: u32,
}

struct Extraction<'a> {
    runtime: &'a Arc<Runtime>,
    fdi: Fdi,
    notify: u32,
    scratch: ExecutableMapping,
}

impl Extraction<'_> {
    fn buffer(&mut self, data: &[u8]) -> u32 {
        assert!(data.len() <= self.scratch.size());
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.scratch.as_mut_ptr(), data.len())
        };
        self.scratch.base() as u32
    }

    fn notify(&mut self, reason: u32, notification: &Notification) -> Result<u32, u32> {
        let offset = BUFFER_SIZE;
        let address = unsafe { self.scratch.as_mut_ptr().add(offset).cast::<Notification>() };
        unsafe { std::ptr::copy_nonoverlapping(notification, address, 1) };
        callback(self.runtime, self.notify, &[reason, address as u32]).map_err(|_| USER_ABORT)
    }

    fn extract(&mut self, file: GuestFile<'_>, path: u32, user: u32) -> Result<(), u32> {
        let mut file = BufReader::new(file);
        let metadata = header(file.get_mut())?;
        if metadata.flags & 3 != 0 {
            // The decoder supports a single cabinet, including folder blocks
            // shared by multiple files within that cabinet.
            return Err(CORRUPT_CABINET);
        }
        file.seek(SeekFrom::Start(0)).map_err(|_| CORRUPT_CABINET)?;
        let mut cabinet = cab::Cabinet::new(file).map_err(|error| {
            mead_rt::log!(format_args!("FDICopy: {error}"));
            if error.kind() == io::ErrorKind::Unsupported {
                BAD_COMPRESSION
            } else {
                CORRUPT_CABINET
            }
        })?;
        let empty = self.buffer(&[0]);
        let notice = Notification {
            name: empty,
            disk: empty,
            path,
            user,
            set: metadata.set,
            cabinet: metadata.index,
            ..Notification::default()
        };
        if self.notify(0, &notice)? == FAILURE {
            return Err(USER_ABORT);
        }
        let files: Vec<_> = cabinet
            .folder_entries()
            .enumerate()
            .flat_map(|(folder, entry)| {
                entry.file_entries().map(move |file| (folder, file.clone()))
            })
            .collect();
        let mut chunk = vec![0u8; BUFFER_SIZE];
        for (folder, file) in files {
            let name: Vec<_> = file.name().bytes().chain([0]).collect();
            if name.len() > BUFFER_SIZE {
                return Err(CORRUPT_CABINET);
            }
            let attributes = u16::from(file.is_read_only())
                | (u16::from(file.is_hidden()) << 1)
                | (u16::from(file.is_system()) << 2)
                | (u16::from(file.is_archive()) << 5)
                | (u16::from(file.is_exec()) << 6)
                | (u16::from(file.is_name_utf()) << 7);
            let (date, time) = file.datetime().map_or((0, 0), |value| {
                let date = ((value.year() - 1980) as u16) << 9
                    | (u16::from(u8::from(value.month())) << 5)
                    | u16::from(value.day());
                let time = (u16::from(value.hour()) << 11)
                    | (u16::from(value.minute()) << 5)
                    | u16::from(value.second() / 2);
                (date, time)
            });
            let mut notice = Notification {
                name: self.buffer(&name),
                size: file.uncompressed_size(),
                user,
                date,
                time,
                folder: folder as u16,
                attributes,
                ..Notification::default()
            };
            let target = self.notify(2, &notice)?;
            if target == FAILURE {
                return Err(USER_ABORT);
            }
            if target == 0 {
                continue;
            }
            let result = (|| {
                let mut data = cabinet
                    .read_file(file.name())
                    .map_err(|_| CORRUPT_CABINET)?;
                let mut remaining = file.uncompressed_size() as usize;
                while remaining != 0 {
                    let count = remaining.min(chunk.len());
                    data.read_exact(&mut chunk[..count])
                        .map_err(|_| CORRUPT_CABINET)?;
                    let buffer = self.buffer(&chunk[..count]);
                    let written = callback(
                        self.runtime,
                        self.fdi.write,
                        &[target, buffer, count as u32],
                    )
                    .map_err(|_| TARGET_FILE)?;
                    if written != count as u32 {
                        return Err(TARGET_FILE);
                    }
                    remaining -= count;
                }
                Ok(())
            })();
            if let Err(error) = result {
                let _ = callback(self.runtime, self.fdi.close, &[target]);
                return Err(error);
            }
            notice.name = self.buffer(&name);
            notice.handle = target;
            notice.size = u32::from(file.is_exec());
            if self.notify(3, &notice)? == 0 {
                return Err(USER_ABORT);
            }
            if self.runtime.trace {
                mead_rt::log!(format_args!(
                    "FDICopy extracted {:?} ({} bytes)",
                    file.name(),
                    file.uncompressed_size(),
                ));
            }
        }
        Ok(())
    }
}

pub fn dispatch(runtime: &Arc<Runtime>, name: &str, a: &[u32]) -> Option<u32> {
    if name == "FDICreate" {
        let fdi = Fdi {
            free: a[1],
            open: a[2],
            read: a[3],
            write: a[4],
            close: a[5],
            seek: a[6],
            error: a[8],
        };
        if a[..7].contains(&0) || !matches!(a[7] as i32, -1..=1) || a[8] == 0 {
            fdi.set_error(ALLOC_FAIL, 87);
            return Some(0);
        }
        fdi.set_error(0, 0);
        let handle = callback(runtime, a[0], &[64]).unwrap_or(0);
        if handle == 0 {
            fdi.set_error(ALLOC_FAIL, 8);
        } else {
            runtime.cabinets.lock().unwrap().insert(handle, fdi);
        }
        return Some(handle);
    }
    if !matches!(name, "FDIDestroy" | "FDIIsCabinet" | "FDICopy") {
        return None;
    }
    if name == "FDIDestroy" {
        let fdi = runtime.cabinets.lock().unwrap().remove(&a[0]);
        return Some(fdi.is_some_and(|fdi| callback(runtime, fdi.free, &[a[0]]).is_ok()) as u32);
    }
    let fdi = runtime.cabinets.lock().unwrap().get(&a[0]).copied();
    let Some(fdi) = fdi else {
        mead_rt::set_guest_last_error(6);
        return Some(0);
    };
    let result = (|| -> Result<(), u32> {
        fdi.set_error(0, 0);
        let scratch = ExecutableMapping::allocate_x86(BUFFER_SIZE, 0).map_err(|_| ALLOC_FAIL)?;
        if name == "FDIIsCabinet" {
            if a[2] == 0 {
                return Err(NOT_A_CABINET);
            }
            let mut file = GuestFile {
                runtime,
                fdi,
                handle: a[1],
                scratch,
            };
            let header = header(&mut file)?;
            let output = [
                header.size,
                u32::from(header.folders) | (u32::from(header.files) << 16),
                u32::from(header.set) | (u32::from(header.index) << 16),
                u32::from(header.flags & 4 != 0),
                u32::from(header.flags & 1 != 0),
                u32::from(header.flags & 2 != 0),
            ];
            unsafe { (a[2] as *mut [u32; 6]).write_unaligned(output) };
            return Ok(());
        }
        if a[1] == 0 || a[2] == 0 || a[3] != 0 || a[4] == 0 || a[5] != 0 {
            return Err(USER_ABORT);
        }
        let mut reader = Extraction {
            runtime,
            fdi,
            notify: a[4],
            scratch: ExecutableMapping::allocate_x86(BUFFER_SIZE + 40, 0)
                .map_err(|_| ALLOC_FAIL)?,
        };
        let path = unsafe { CStr::from_ptr(a[2] as *const i8) }.to_bytes();
        let name = unsafe { CStr::from_ptr(a[1] as *const i8) }.to_bytes();
        let full_path: Vec<_> = path.iter().chain(name).copied().chain([0]).collect();
        if full_path.len() > BUFFER_SIZE {
            return Err(CABINET_NOT_FOUND);
        }
        let path = reader.buffer(&full_path);
        let handle =
            callback(runtime, fdi.open, &[path, 0x8000, 0]).map_err(|_| CABINET_NOT_FOUND)?;
        if handle == FAILURE {
            return Err(CABINET_NOT_FOUND);
        }
        let result = reader.extract(
            GuestFile {
                runtime,
                fdi,
                handle,
                scratch,
            },
            a[2],
            a[6],
        );
        let _ = callback(runtime, fdi.close, &[handle]);
        result
    })();
    if let Err(operation) = result {
        let kind = match operation {
            CABINET_NOT_FOUND => 2,
            ALLOC_FAIL => 8,
            TARGET_FILE => 29,
            USER_ABORT => 1223,
            _ => 13,
        };
        fdi.set_error(operation, kind);
        mead_rt::set_guest_last_error(kind);
        return Some(0);
    }
    Some(1)
}
