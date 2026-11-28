use crate::{kernel32, storage};
use mead_rt as rt;

const MODULE_LIST_STREAM: u32 = 4;
const SYSTEM_INFO_STREAM: u32 = 7;
const EXCEPTION_STREAM: u32 = 6;
const MISC_INFO_STREAM: u32 = 15;
const AMD64_CONTEXT_SIZE: usize = 0x4d0;

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) struct Module {
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
    pub name: String,
}

type UserStream<'a> = (u32, &'a [u8]);

unsafe fn read_user_streams<'a>(info: *const u8) -> Result<Vec<UserStream<'a>>, u32> {
    if info.is_null() {
        return Ok(Vec::new());
    }
    let count = unsafe { info.cast::<u32>().read_unaligned() } as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    // MINIDUMP_USER_STREAM_INFORMATION uses 4-byte packing.
    let array = unsafe { info.add(4).cast::<*const u8>().read_unaligned() };
    if array.is_null() || count > (u32::MAX as usize - 80) / 12 {
        return Err(87);
    }
    let mut streams = Vec::new();
    streams.try_reserve_exact(count).map_err(|_| 8u32)?;
    for index in 0..count {
        let entry = unsafe { array.add(index * 16) };
        let kind = unsafe { entry.cast::<u32>().read_unaligned() };
        let len = unsafe { entry.add(4).cast::<u32>().read_unaligned() } as usize;
        let buffer = unsafe { entry.add(8).cast::<*const u8>().read_unaligned() };
        if !matches!(kind, 10 | 11 | 0x1_0000..=u32::MAX) || (buffer.is_null() && len != 0) {
            return Err(87);
        }
        let data = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(buffer, len) }
        };
        streams.push((kind, data));
    }
    Ok(streams)
}

fn normal_dump(
    pid: u32,
    modules: &[Module],
    exception: Option<(u32, &[u8], &[u8])>,
    user_streams: &[UserStream<'_>],
) -> Result<Vec<u8>, u32> {
    let stream_count = 3 + usize::from(exception.is_some()) + user_streams.len();
    let mut dump = vec![0; 32 + 12 * stream_count];
    dump[0..4].copy_from_slice(b"MDMP");
    put_u32(&mut dump, 4, 0xa793);
    put_u32(&mut dump, 8, stream_count as u32);
    put_u32(&mut dump, 12, 32);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as u32);
    put_u32(&mut dump, 20, timestamp);

    let mut index = 0;
    let mut append_stream = |dump: &mut Vec<u8>, stream_type, data: &[u8]| {
        let directory = 32 + 12 * index;
        let rva = dump.len() as u32;
        put_u32(dump, directory, stream_type);
        put_u32(dump, directory + 4, data.len() as u32);
        put_u32(dump, directory + 8, rva);
        dump.extend_from_slice(data);
        index += 1;
    };

    let mut system = [0; 56];
    system[0] = 9; // PROCESSOR_ARCHITECTURE_AMD64
    system[6] = std::thread::available_parallelism().map_or(1, |n| n.get().min(255) as u8);
    system[7] = 1; // VER_NT_WORKSTATION
    let version = kernel32::GetVersion();
    put_u32(&mut system, 8, version & 255);
    put_u32(&mut system, 12, (version >> 8) & 255);
    put_u32(&mut system, 16, version >> 16);
    put_u32(&mut system, 20, 2); // VER_PLATFORM_WIN32_NT
    append_stream(&mut dump, SYSTEM_INFO_STREAM, &system);

    let mut misc = [0; 24];
    put_u32(&mut misc, 0, 24);
    put_u32(&mut misc, 4, 1); // MINIDUMP_MISC1_PROCESS_ID
    put_u32(&mut misc, 8, pid);
    append_stream(&mut dump, MISC_INFO_STREAM, &misc);

    const MODULE_RECORD_SIZE: usize = 108;
    let mut records = vec![0; 4 + MODULE_RECORD_SIZE * modules.len()];
    put_u32(&mut records, 0, modules.len() as u32);
    let names_rva = dump.len() + records.len();
    let mut names = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        let offset = 4 + index * MODULE_RECORD_SIZE;
        records[offset..offset + 8].copy_from_slice(&module.base.to_le_bytes());
        put_u32(&mut records, offset + 8, module.size);
        put_u32(&mut records, offset + 16, module.timestamp);
        put_u32(&mut records, offset + 20, (names_rva + names.len()) as u32);
        let length_offset = names.len();
        names.extend_from_slice(&[0; 4]);
        for unit in module.name.encode_utf16() {
            names.extend_from_slice(&unit.to_le_bytes());
        }
        let byte_length = (names.len() - length_offset - 4) as u32;
        put_u32(&mut names, length_offset, byte_length);
        names.extend_from_slice(&[0; 2]);
        names.resize(names.len().next_multiple_of(4), 0);
    }
    append_stream(&mut dump, MODULE_LIST_STREAM, &records);
    dump.extend_from_slice(&names);

    if let Some((thread, record, context)) = exception {
        let mut stream = [0; 168];
        put_u32(&mut stream, 0, thread);
        stream[8..16].copy_from_slice(&record[..8]);
        stream[24..32].copy_from_slice(&record[16..24]);
        let parameters = u32::from_le_bytes(record[24..28].try_into().unwrap()).min(15);
        put_u32(&mut stream, 32, parameters);
        let parameter_bytes = parameters as usize * 8;
        stream[40..40 + parameter_bytes].copy_from_slice(&record[32..32 + parameter_bytes]);
        put_u32(&mut stream, 160, context.len() as u32);
        let context_rva = (dump.len() + stream.len()) as u32;
        put_u32(&mut stream, 164, context_rva);
        append_stream(&mut dump, EXCEPTION_STREAM, &stream);
        dump.extend_from_slice(context);
    }
    let user_bytes = user_streams
        .iter()
        .try_fold(0usize, |total, (_, data)| {
            total.checked_add(data.len().next_multiple_of(4))
        })
        .ok_or(87u32)?;
    if user_bytes > u32::MAX as usize - dump.len() {
        return Err(87);
    }
    dump.try_reserve_exact(user_bytes).map_err(|_| 8u32)?;
    for &(kind, data) in user_streams {
        append_stream(&mut dump, kind, data);
        dump.resize(dump.len().next_multiple_of(4), 0);
    }
    Ok(dump)
}

fn fail(error: u32) -> i32 {
    rt::set_guest_last_error(0x8007_0000 | error);
    0
}

pub unsafe extern "win64" fn MiniDumpWriteDump(
    process: usize,
    pid: u32,
    file: usize,
    dump_type: u32,
    exception: *const u8,
    user_streams: *const u8,
    callback: *const u8,
) -> i32 {
    let target = kernel32::GetProcessId(process);
    if target == 0 {
        return fail(6);
    }
    if target != pid {
        return fail(87);
    }
    if pid != kernel32::GetCurrentProcessId() || dump_type != 0 || !callback.is_null() {
        return fail(50);
    }
    let exception = if exception.is_null() {
        None
    } else {
        let thread = unsafe { exception.cast::<u32>().read_unaligned() };
        let pointers = unsafe { exception.add(4).cast::<*const *const u8>().read_unaligned() };
        if pointers.is_null() {
            return fail(87);
        }
        let record = unsafe { pointers.read_unaligned() };
        let context = unsafe { pointers.add(1).read_unaligned() };
        if record.is_null() || context.is_null() {
            return fail(87);
        }
        Some(unsafe {
            (
                thread,
                std::slice::from_raw_parts(record, 152),
                std::slice::from_raw_parts(context, AMD64_CONTEXT_SIZE),
            )
        })
    };
    let user_streams = match unsafe { read_user_streams(user_streams) } {
        Ok(streams) => streams,
        Err(error) => return fail(error),
    };
    let dump = match normal_dump(
        pid,
        &kernel32::dump_guest_modules(),
        exception,
        &user_streams,
    ) {
        Ok(dump) => dump,
        Err(error) => return fail(error),
    };
    let mut written = 0;
    if unsafe {
        storage::WriteFile(
            file,
            dump.as_ptr(),
            dump.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return fail(rt::guest_last_error());
    }
    if written as usize != dump.len() {
        return fail(29);
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dbghelp_writes_dump_to_guest_file_handle() {
        use std::io::{Read, Seek, SeekFrom};

        let path = std::env::temp_dir().join(format!("mead-dbghelp-{}.dmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        let handle = storage::receive_disk_file(file.try_clone().unwrap().into(), 0).unwrap();
        let data = b"mead diagnostic";
        let mut entry = [0u8; 16];
        put_u32(&mut entry, 0, 0x10000);
        put_u32(&mut entry, 4, data.len() as u32);
        entry[8..].copy_from_slice(&(data.as_ptr() as usize).to_le_bytes());
        let mut info = [0u8; 12];
        put_u32(&mut info, 0, 1);
        info[4..].copy_from_slice(&(entry.as_ptr() as usize).to_le_bytes());
        let result = unsafe {
            MiniDumpWriteDump(
                kernel32::GetCurrentProcess(),
                kernel32::GetCurrentProcessId(),
                handle,
                0,
                std::ptr::null(),
                info.as_ptr(),
                std::ptr::null(),
            )
        };
        assert_eq!(storage::CloseHandle(handle), 1);
        assert_eq!(result, 1);
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut dump = Vec::new();
        file.read_to_end(&mut dump).unwrap();
        let read = |offset| u32::from_le_bytes(dump[offset..offset + 4].try_into().unwrap());
        assert_eq!(&dump[..4], b"MDMP");
        assert_eq!(read(8), 4);
        assert_eq!(read(68), 0x10000);
        assert_eq!(read(72) as usize, data.len());
        let rva = read(76) as usize;
        assert_eq!(&dump[rva..rva + data.len()], data);
    }

    #[test]
    fn dbghelp_resolves_and_serializes_exception_stream() {
        let module = unsafe { kernel32::LoadLibraryA(c"dbghelp.dll".as_ptr().cast()) };
        assert_ne!(module, 0);
        assert_eq!(
            unsafe { kernel32::GetProcAddress(module, c"MiniDumpWriteDump".as_ptr().cast()) },
            MiniDumpWriteDump as *const () as usize
        );

        let mut record = [0; 152];
        put_u32(&mut record, 0, 0xc000_0005);
        let context = [0x5a; AMD64_CONTEXT_SIZE];
        let module = Module {
            base: 0x140000000,
            size: 0x2000,
            timestamp: 42,
            name: "app.exe".into(),
        };
        let dump = normal_dump(25, &[module], Some((8, &record, &context)), &[]).unwrap();
        let read = |offset| u32::from_le_bytes(dump[offset..offset + 4].try_into().unwrap());
        assert_eq!(&dump[..4], b"MDMP");
        assert_eq!(read(8), 4);
        assert_eq!(read(56), MODULE_LIST_STREAM);
        assert_eq!(read(60), 112);
        let modules = read(64) as usize;
        assert_eq!(read(modules), 1);
        assert_eq!(read(modules + 12), 0x2000);
        assert_eq!(read(modules + 20), 42);
        let name = read(modules + 24) as usize;
        assert_eq!(read(name), 14);
        assert_eq!(&dump[name + 4..name + 20], b"a\0p\0p\0.\0e\0x\0e\0\0\0");
        assert_eq!(read(68), EXCEPTION_STREAM);
        assert_eq!(read(72), 168);
        let stream = read(76) as usize;
        assert_eq!(read(stream), 8);
        assert_eq!(read(stream + 8), 0xc000_0005);
        assert_eq!(read(stream + 160) as usize, AMD64_CONTEXT_SIZE);
        assert_eq!(&dump[read(stream + 164) as usize..], &context);
    }
}
