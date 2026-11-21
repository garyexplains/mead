//! 32-bit SID and access-token layouts for Mead's virtual Windows user.
use super::{low_allocate, Allocations};
use std::{ptr, sync::Mutex};

pub const PROCESS_TOKEN: u32 = 0x2_0088;
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

pub unsafe fn dispatch(
    name: &str,
    a: &[u32],
    allocations: &Mutex<Allocations>,
) -> Option<(u32, u32)> {
    Some(match name {
        "GetUserNameW" if a[1] != 0 => {
            let name: Vec<_> = "Default".encode_utf16().chain([0]).collect();
            let size = a[1] as *mut u32;
            let capacity = unsafe { size.read_unaligned() } as usize;
            unsafe { size.write_unaligned(name.len() as u32) };
            if a[0] == 0 || capacity < name.len() {
                mead_rt::set_guest_last_error(122);
                (2, 0)
            } else {
                unsafe { ptr::copy_nonoverlapping(name.as_ptr(), a[0] as *mut u16, name.len()) };
                (2, 1)
            }
        }
        "OpenProcessToken" if a[2] != 0 => {
            unsafe { (a[2] as *mut u32).write_unaligned(PROCESS_TOKEN) };
            (3, 1)
        }
        "OpenThreadToken" => {
            mead_rt::set_guest_last_error(1008); // ERROR_NO_TOKEN
            (4, 0)
        }
        "AllocateAndInitializeSid" => {
            if a[0] == 0 || a[1] > 8 || a[10] == 0 {
                mead_rt::set_guest_last_error(87);
                return Some((11, 0));
            }
            let count = a[1] as usize;
            let address = low_allocate(allocations, 8 + 4 * count);
            if address == 0 {
                mead_rt::set_guest_last_error(8);
                return Some((11, 0));
            }
            unsafe {
                let sid = address as *mut u8;
                sid.write(1);
                sid.add(1).write(count as u8);
                ptr::copy_nonoverlapping(a[0] as *const u8, sid.add(2), 6);
                ptr::copy_nonoverlapping(a[2..].as_ptr(), sid.add(8).cast(), count);
                (a[10] as *mut u32).write_unaligned(address);
            }
            (11, 1)
        }
        "FreeSid" => {
            allocations.lock().unwrap().remove(&a[0]);
            (1, 0)
        }
        "EqualSid" => (
            2,
            u32::from(
                unsafe { sid(a[0]).zip(sid(a[1])) }.is_some_and(|(left, right)| left == right),
            ),
        ),
        "GetTokenInformation" => {
            let result = unsafe { token_information(a) };
            (5, result.into())
        }
        _ => return None,
    })
}

unsafe fn sid<'a>(address: u32) -> Option<&'a [u8]> {
    if address == 0 {
        return None;
    }
    let ptr = address as *const u8;
    let count = unsafe { ptr.add(1).read() } as usize;
    if unsafe { ptr.read() } != 1 || count > 15 {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, 8 + 4 * count) })
}

unsafe fn token_information(a: &[u32]) -> bool {
    if a[0] != PROCESS_TOKEN || a[4] == 0 {
        mead_rt::set_guest_last_error(87);
        return false;
    }
    // An administrator inside the guest prefix has no extra host privileges.
    let (size, value) = match a[1] {
        2 => (12 + ADMINISTRATORS.len(), 1), // TokenGroups
        18 => (4, 1),                        // TokenElevationTypeDefault
        20 => (4, 1),                        // TokenElevation
        _ => {
            mead_rt::set_guest_last_error(87);
            return false;
        }
    };
    unsafe { (a[4] as *mut u32).write_unaligned(size as u32) };
    if a[2] == 0 || (a[3] as usize) < size {
        mead_rt::set_guest_last_error(122);
        return false;
    }
    unsafe {
        let out = a[2] as *mut u32;
        out.write_unaligned(value);
        if a[1] == 2 {
            out.add(1).write_unaligned(a[2] + 12);
            out.add(2).write_unaligned(7); // Mandatory, enabled by default, enabled.
            ptr::copy_nonoverlapping(
                ADMINISTRATORS.as_ptr(),
                out.add(3).cast(),
                ADMINISTRATORS.len(),
            );
        }
    }
    true
}
