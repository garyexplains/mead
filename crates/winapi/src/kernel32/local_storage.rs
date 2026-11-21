//! Win32 dynamic TLS and FLS slots. Slot indices belong to the process and
//! values belong to the calling thread.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Mutex;

pub(super) struct Slots<const FIBER: bool> {
    allocated: Mutex<Vec<bool>>,
}

thread_local! {
    static VALUES: RefCell<HashMap<(bool, u32), usize>> = RefCell::new(HashMap::new());
}

impl<const FIBER: bool> Slots<FIBER> {
    pub(super) const fn new() -> Self {
        Self {
            allocated: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn allocate(&self) -> u32 {
        let mut slots = self.allocated.lock().unwrap();
        if slots.len() >= (u32::MAX - 1) as usize {
            mead_rt::set_guest_last_error(8);
            return u32::MAX;
        }
        // Never recycle an index while another thread may still hold its value.
        slots.push(true);
        slots.len() as u32
    }

    pub(super) fn free(&self, index: u32) -> i32 {
        let mut slots = self.allocated.lock().unwrap();
        match index.checked_sub(1).and_then(|i| slots.get_mut(i as usize)) {
            Some(active) if *active => {
                *active = false;
                VALUES.with_borrow_mut(|values| values.remove(&(FIBER, index)));
                1
            }
            _ => {
                mead_rt::set_guest_last_error(87);
                0
            }
        }
    }

    pub(super) fn set(&self, index: u32, value: usize) -> i32 {
        let slots = self.allocated.lock().unwrap();
        if !Self::valid(&slots, index) {
            mead_rt::set_guest_last_error(87);
            return 0;
        }
        VALUES.with_borrow_mut(|values| {
            if value == 0 {
                values.remove(&(FIBER, index));
            } else {
                values.insert((FIBER, index), value);
            }
        });
        1
    }

    pub(super) fn get(&self, index: u32, set_last_error: bool) -> usize {
        let slots = self.allocated.lock().unwrap();
        let valid = Self::valid(&slots, index);
        if set_last_error {
            mead_rt::set_guest_last_error(if valid { 0 } else { 87 });
        }
        if valid {
            VALUES.with_borrow(|values| values.get(&(FIBER, index)).copied().unwrap_or(0))
        } else {
            0
        }
    }

    fn valid(slots: &[bool], index: u32) -> bool {
        index.checked_sub(1).and_then(|i| slots.get(i as usize)) == Some(&true)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn threads_have_independent_values_for_the_same_slot() {
        use super::super::{
            FlsAlloc, FlsFree, FlsGetValue, FlsSetValue, TlsAlloc, TlsFree, TlsGetValue,
            TlsSetValue,
        };
        let tls = TlsAlloc();
        let fls = FlsAlloc(0);
        assert_eq!(TlsSetValue(tls, 11), 1);
        assert_eq!(FlsSetValue(fls, 22), 1);
        std::thread::spawn(move || {
            assert_eq!(TlsGetValue(tls), 0);
            assert_eq!(FlsGetValue(fls), 0);
            assert_eq!(TlsSetValue(tls, 33), 1);
            assert_eq!(FlsSetValue(fls, 44), 1);
        })
        .join()
        .unwrap();
        assert_eq!(TlsGetValue(tls), 11);
        assert_eq!(FlsGetValue(fls), 22);
        assert_eq!(TlsFree(tls), 1);
        assert_eq!(FlsFree(fls), 1);
        assert_eq!(TlsSetValue(tls, 99), 0);
        assert_eq!(FlsSetValue(fls, 99), 0);
    }
}
