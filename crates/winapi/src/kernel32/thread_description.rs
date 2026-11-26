//! Guest thread descriptions with Windows UTF-16 and LocalFree ownership.
use std::cell::RefCell;
use std::ptr;
use std::sync::{Arc, Mutex};

pub(super) type Description = Arc<Mutex<Vec<u16>>>;
thread_local! {
    static CURRENT: RefCell<Description> = RefCell::new(Description::default());
}

pub(super) fn current() -> Description {
    CURRENT.with(|slot| slot.borrow().clone())
}

pub(super) fn install(description: Description) {
    CURRENT.with(|slot| *slot.borrow_mut() = description);
}

fn describe(handle: usize, _access: u32) -> Result<Description, i32> {
    if handle == super::GetCurrentThread() {
        return Ok(current());
    }
    #[cfg(target_os = "linux")]
    if let Some(record) = super::child_thread_handle(handle) {
        if record.access & _access == 0 {
            return Err(0x8007_0005u32 as i32); // ERROR_ACCESS_DENIED
        }
        return record
            .thread
            .description
            .clone()
            .ok_or(0x8007_0032u32 as i32);
    }
    super::THREAD_EXIT_CODES
        .lock()
        .unwrap()
        .get(&handle)
        .map(|thread| thread.description.clone())
        .ok_or(0x8007_0006u32 as i32) // ERROR_INVALID_HANDLE
}

const INVALID: i32 = 0x8007_0057u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007_000eu32 as i32;

pub unsafe extern "win64" fn SetThreadDescription(thread: usize, name: *const u16) -> i32 {
    if name.is_null() {
        return INVALID;
    }
    let description = match describe(thread, 0x0020 | 0x0400) {
        Ok(description) => description,
        Err(error) => return error,
    };
    for len in 0..(u16::MAX as usize / 2) {
        if unsafe { name.add(len).read_unaligned() } == 0 {
            let mut units = Vec::<u16>::new();
            if units.try_reserve_exact(len).is_err() {
                return OUT_OF_MEMORY;
            }
            unsafe {
                ptr::copy_nonoverlapping(name.cast::<u8>(), units.as_mut_ptr().cast(), len * 2);
                units.set_len(len);
            }
            *description.lock().unwrap() = units;
            return 0;
        }
    }
    INVALID
}

pub unsafe extern "win64" fn GetThreadDescription(thread: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write_unaligned(0) };
    let description = match describe(thread, 0x0040 | 0x0800) {
        Ok(description) => description,
        Err(error) => return error,
    };
    let units = description.lock().unwrap();
    let address = super::LocalAlloc(0, (units.len() + 1) * 2);
    if address == 0 {
        return OUT_OF_MEMORY;
    }
    unsafe {
        let text = address as *mut u16;
        ptr::copy_nonoverlapping(units.as_ptr(), text, units.len());
        text.add(units.len()).write(0);
        out.write_unaligned(address);
    }
    0
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn thread_description_round_trips_through_duplicate_handles() {
    unsafe {
        let thread = super::GetCurrentThread();
        let process = super::GetCurrentProcess();
        let mut query = 0;
        assert_eq!(
            super::DuplicateHandle(process, thread, process, &mut query, 0x0800, 0, 0),
            1
        );
        let units = [0x03bb, 0xd83d, 0xde00, 0];
        assert_eq!(
            SetThreadDescription(query, units.as_ptr()),
            0x8007_0005u32 as i32
        );
        assert_eq!(SetThreadDescription(thread, units.as_ptr()), 0);
        let mut output = 0;
        assert_eq!(GetThreadDescription(query, &mut output), 0);
        assert_eq!(
            std::slice::from_raw_parts(output as *const u16, units.len()),
            &units
        );
        assert_eq!(super::LocalFree(output), 0);
        assert_eq!(crate::storage::CloseHandle(query), 1);
        assert_eq!(
            GetThreadDescription(query, &mut output),
            0x8007_0006u32 as i32
        );
        assert_eq!(output, 0);
    }
}
