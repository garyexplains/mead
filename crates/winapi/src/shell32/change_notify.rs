//! Shell change subscriptions for windows in the current guest process.

#[cfg(windows)]
#[link(name = "shell32")]
unsafe extern "system" {
    #[link_name = "SHChangeNotify"]
    fn host_notify(event: i32, flags: u32, first: *const u8, second: *const u8);
    #[link_name = "SHChangeNotifyRegister"]
    fn host_register(
        hwnd: usize,
        sources: i32,
        events: i32,
        msg: u32,
        count: i32,
        entries: *const u8,
    ) -> u32;
    #[link_name = "SHChangeNotifyDeregister"]
    fn host_deregister(cookie: u32) -> i32;
    #[link_name = "SHChangeNotification_Lock"]
    fn host_lock(handle: usize, process: u32, items: *mut usize, event: *mut i32) -> usize;
    #[link_name = "SHChangeNotification_Unlock"]
    fn host_unlock(handle: usize) -> i32;
}

#[cfg(windows)]
pub unsafe extern "win64" fn SHChangeNotify(
    event: i32,
    flags: u32,
    first: *const u8,
    second: *const u8,
) {
    unsafe { host_notify(event, flags, first, second) };
    crate::kernel32::refresh_guest_static_tls_after_host_call();
}

#[cfg(windows)]
pub unsafe extern "win64" fn SHChangeNotifyRegister(
    hwnd: usize,
    sources: i32,
    events: i32,
    msg: u32,
    count: i32,
    entries: *const u8,
) -> u32 {
    let result = unsafe { host_register(hwnd, sources, events, msg, count, entries) };
    crate::kernel32::refresh_guest_static_tls_after_host_call();
    result
}

#[cfg(windows)]
pub extern "win64" fn SHChangeNotifyDeregister(cookie: u32) -> i32 {
    let result = unsafe { host_deregister(cookie) };
    crate::kernel32::refresh_guest_static_tls_after_host_call();
    result
}

#[cfg(windows)]
pub unsafe extern "win64" fn SHChangeNotification_Lock(
    handle: usize,
    process: u32,
    items: *mut usize,
    event: *mut i32,
) -> usize {
    let result = unsafe { host_lock(handle, process, items, event) };
    crate::kernel32::refresh_guest_static_tls_after_host_call();
    result
}

#[cfg(windows)]
pub extern "win64" fn SHChangeNotification_Unlock(handle: usize) -> i32 {
    let result = unsafe { host_unlock(handle) };
    crate::kernel32::refresh_guest_static_tls_after_host_call();
    result
}

#[cfg(any(target_os = "linux", windows))]
pub unsafe extern "win64" fn NTSHChangeNotifyRegister(
    hwnd: usize,
    sources: i32,
    events: i32,
    message: u32,
    count: i32,
    entries: *const u8,
) -> u32 {
    unsafe { SHChangeNotifyRegister(hwnd, sources | 0x8000, events, message, count, entries) }
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use crate::{
        kernel32::{GetACP, GetCurrentProcessId, decode_code_page, guest_absolute_path},
        shell32::item_id::{
            ILIsEqual, ILIsParent, filesystem_item_units, item_path, serialized_pidl_size,
        },
        user32::{IsWindow, SendMessageW},
    };
    use mead_host::linux::ExecutableMapping;
    use std::{
        collections::BTreeMap,
        sync::{
            LazyLock, Mutex,
            atomic::{AtomicU32, Ordering},
        },
    };

    const SHELL_LEVEL: i32 = 2;
    const NEW_DELIVERY: i32 = 0x8000;

    struct Watch {
        root: Option<Vec<u8>>,
        recursive: bool,
    }

    struct Subscription {
        window: usize,
        message: u32,
        sources: i32,
        events: i32,
        watches: Vec<Watch>,
        x86: bool,
    }

    static NEXT_COOKIE: AtomicU32 = AtomicU32::new(1);
    static SUBSCRIPTIONS: Mutex<BTreeMap<u32, Subscription>> = Mutex::new(BTreeMap::new());

    pub(crate) fn forget(window: usize) {
        SUBSCRIPTIONS
            .lock()
            .unwrap()
            .retain(|_, subscription| subscription.window != window);
    }

    unsafe fn duplicate(item: *const u8) -> Option<Vec<u8>> {
        let size = unsafe { serialized_pidl_size(item.cast()) }?;
        (size != 0).then(|| unsafe { std::slice::from_raw_parts(item, usize::from(size)) }.to_vec())
    }

    pub unsafe fn register(
        window: usize,
        sources: i32,
        events: i32,
        message: u32,
        count: i32,
        entries: *const u8,
        x86: bool,
    ) -> u32 {
        if IsWindow(window) == 0 || count <= 0 || entries.is_null() {
            return 0;
        }
        let mut watches = Vec::new();
        if watches.try_reserve_exact(count as usize).is_err() {
            return 0;
        }
        let stride = if x86 { 8 } else { 16 };
        for index in 0..count as usize {
            let entry = unsafe { entries.add(index * stride) };
            let (item, recursive) = if x86 {
                let [item, recursive] = unsafe { entry.cast::<[u32; 2]>().read_unaligned() };
                (item as usize, recursive)
            } else {
                unsafe {
                    (
                        entry.cast::<usize>().read_unaligned(),
                        entry.add(8).cast::<u32>().read_unaligned(),
                    )
                }
            };
            let root = if item == 0 {
                None
            } else {
                let Some(root) = (unsafe { duplicate(item as *const u8) }) else {
                    return 0;
                };
                Some(root)
            };
            watches.push(Watch {
                root,
                recursive: recursive != 0,
            });
        }
        let mut subscriptions = SUBSCRIPTIONS.lock().unwrap();
        let cookie = loop {
            let cookie = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
            if cookie != 0 && !subscriptions.contains_key(&cookie) {
                break cookie;
            }
        };
        subscriptions.insert(
            cookie,
            Subscription {
                window,
                message,
                sources,
                events,
                watches,
                x86,
            },
        );
        cookie
    }

    pub unsafe extern "win64" fn SHChangeNotifyRegister(
        window: usize,
        sources: i32,
        events: i32,
        message: u32,
        count: i32,
        entries: *const u8,
    ) -> u32 {
        unsafe { register(window, sources, events, message, count, entries, false) }
    }

    pub extern "win64" fn SHChangeNotifyDeregister(cookie: u32) -> i32 {
        i32::from(SUBSCRIPTIONS.lock().unwrap().remove(&cookie).is_some())
    }

    fn from_path(path: &str) -> Option<Vec<u8>> {
        let path = if path.starts_with('/') {
            path.into()
        } else {
            guest_absolute_path(path)?
        };
        let units = path.encode_utf16().collect::<Vec<_>>();
        Some(
            filesystem_item_units(&units)?
                .into_iter()
                .flat_map(u16::to_le_bytes)
                .collect(),
        )
    }

    unsafe fn notification_item(kind: u32, item: *const u8) -> Option<Vec<u8>> {
        if item.is_null() {
            return None;
        }
        match kind {
            0 => unsafe { duplicate(item) },
            1 => {
                let bytes = unsafe { std::ffi::CStr::from_ptr(item.cast()) }.to_bytes();
                from_path(&decode_code_page(bytes, GetACP()).0)
            }
            5 => from_path(&unsafe { mead_rt::wide_to_string(item.cast()) }?),
            _ => None,
        }
    }

    impl Watch {
        fn matches(&self, items: &[Option<Vec<u8>>; 2]) -> bool {
            let Some(root) = &self.root else { return true };
            if items.iter().all(Option::is_none) {
                return true;
            }
            items.iter().flatten().any(|item| {
                let root = root.as_ptr().cast();
                let item = item.as_ptr().cast();
                if unsafe {
                    ILIsEqual(root, item) != 0
                        || ILIsParent(root, item, i32::from(!self.recursive)) != 0
                } {
                    return true;
                }
                let Some((root, item)) = (unsafe { item_path(root).zip(item_path(item)) }) else {
                    return false;
                };
                let root = root.replace('/', "\\").to_lowercase();
                let item = item.replace('/', "\\").to_lowercase();
                item.strip_prefix(root.trim_end_matches('\\'))
                    .and_then(|path| path.strip_prefix('\\'))
                    .is_some_and(|relative| {
                        !relative.is_empty() && (self.recursive || !relative.contains('\\'))
                    })
            })
        }
    }

    enum Payload {
        Native {
            table: Box<[usize; 2]>,
            _items: [Option<Vec<u8>>; 2],
        },
        X86(ExecutableMapping),
    }

    impl Payload {
        fn new(items: &[Option<Vec<u8>>; 2], x86: bool) -> Option<Self> {
            if !x86 {
                let items = items.clone();
                let table = Box::new(
                    items
                        .each_ref()
                        .map(|item| item.as_ref().map_or(0, |item| item.as_ptr() as usize)),
                );
                return Some(Self::Native {
                    table,
                    _items: items,
                });
            }
            let size = 8 + items.iter().flatten().map(Vec::len).sum::<usize>();
            let mut mapping = ExecutableMapping::allocate_x86(size, 0).ok()?;
            let base = mapping.base() as usize;
            let mut offset = 8;
            let mut table = [0u32; 2];
            for (index, item) in items.iter().enumerate() {
                if let Some(item) = item {
                    let address = unsafe { mapping.as_mut_ptr().add(offset) };
                    unsafe { std::ptr::copy_nonoverlapping(item.as_ptr(), address, item.len()) };
                    table[index] = (base + offset) as u32;
                    offset += item.len();
                }
            }
            unsafe {
                mapping
                    .as_mut_ptr()
                    .cast::<[u32; 2]>()
                    .write_unaligned(table)
            };
            Some(Self::X86(mapping))
        }

        fn address(&self) -> usize {
            match self {
                Self::Native { table, .. } => table.as_ptr() as usize,
                Self::X86(mapping) => mapping.base() as usize,
            }
        }
    }

    struct Delivery {
        payload: Payload,
        event: i32,
        locks: u32,
        sending: bool,
    }

    #[derive(Default)]
    struct Notifications {
        next_handle: u32,
        deliveries: BTreeMap<usize, Delivery>,
        locks: BTreeMap<usize, usize>,
    }

    impl Notifications {
        fn handle(&mut self) -> usize {
            loop {
                self.next_handle = self.next_handle.wrapping_add(1);
                let handle = self.next_handle as usize;
                if handle != 0
                    && !self.deliveries.contains_key(&handle)
                    && !self.locks.contains_key(&handle)
                {
                    return handle;
                }
            }
        }
    }

    static NOTIFICATIONS: LazyLock<Mutex<Notifications>> =
        LazyLock::new(|| Mutex::new(Notifications::default()));

    pub fn lock(handle: usize, process: u32) -> Option<(usize, usize, i32)> {
        if process != GetCurrentProcessId() {
            return None;
        }
        let mut notifications = NOTIFICATIONS.lock().unwrap();
        let delivery = notifications.deliveries.get_mut(&handle)?;
        if !delivery.sending {
            return None;
        }
        delivery.locks = delivery.locks.checked_add(1)?;
        let (table, event) = (delivery.payload.address(), delivery.event);
        let lock = notifications.handle();
        notifications.locks.insert(lock, handle);
        Some((lock, table, event))
    }

    pub unsafe extern "win64" fn SHChangeNotification_Lock(
        handle: usize,
        process: u32,
        items: *mut usize,
        event: *mut i32,
    ) -> usize {
        let Some((lock, table, code)) = lock(handle, process) else {
            return 0;
        };
        if !items.is_null() {
            unsafe { items.write_unaligned(table) };
        }
        if !event.is_null() {
            unsafe { event.write_unaligned(code) };
        }
        lock
    }

    pub extern "win64" fn SHChangeNotification_Unlock(handle: usize) -> i32 {
        let mut notifications = NOTIFICATIONS.lock().unwrap();
        let Some(delivery_handle) = notifications.locks.remove(&handle) else {
            return 0;
        };
        let delivery = notifications.deliveries.get_mut(&delivery_handle).unwrap();
        delivery.locks -= 1;
        if delivery.locks == 0 && !delivery.sending {
            notifications.deliveries.remove(&delivery_handle);
        }
        1
    }

    fn deliver(window: usize, message: u32, event: i32, payload: Payload, new_delivery: bool) {
        if !new_delivery {
            SendMessageW(window, message, payload.address(), event as isize);
            return;
        }
        let handle = {
            let mut notifications = NOTIFICATIONS.lock().unwrap();
            let handle = notifications.handle();
            notifications.deliveries.insert(
                handle,
                Delivery {
                    payload,
                    event,
                    locks: 0,
                    sending: true,
                },
            );
            handle
        };
        SendMessageW(window, message, handle, GetCurrentProcessId() as isize);
        let mut notifications = NOTIFICATIONS.lock().unwrap();
        let delivery = notifications.deliveries.get_mut(&handle).unwrap();
        delivery.sending = false;
        if delivery.locks == 0 {
            notifications.deliveries.remove(&handle);
        }
    }

    pub unsafe extern "win64" fn SHChangeNotify(
        event: i32,
        flags: u32,
        first: *const u8,
        second: *const u8,
    ) {
        let kind = flags & 0xff;
        if !matches!(kind, 0 | 1 | 5) {
            return;
        }
        let items = unsafe {
            [
                notification_item(kind, first),
                notification_item(kind, second),
            ]
        };
        if (!first.is_null() && items[0].is_none()) || (!second.is_null() && items[1].is_none()) {
            return;
        }
        let targets: Vec<_> = SUBSCRIPTIONS
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, entry)| {
                entry.sources & SHELL_LEVEL != 0
                    && entry.events & event != 0
                    && entry.watches.iter().any(|watch| watch.matches(&items))
            })
            .map(|(&cookie, entry)| {
                (
                    cookie,
                    entry.window,
                    entry.message,
                    entry.x86,
                    entry.sources & NEW_DELIVERY != 0,
                )
            })
            .collect();
        for (cookie, window, message, x86, new_delivery) in targets {
            if IsWindow(window) == 0 || !SUBSCRIPTIONS.lock().unwrap().contains_key(&cookie) {
                continue;
            }
            if let Some(payload) = Payload::new(&items, x86) {
                deliver(window, message, event, payload, new_delivery);
            }
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::user32::{CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW};
        use std::{cell::RefCell, ptr::null};

        const LEGACY_MESSAGE: u32 = 0x8101;
        const LOCKED_MESSAGE: u32 = 0x8102;
        const RENAME: i32 = 1;
        thread_local! {
            static RESULTS: RefCell<Vec<(i32, Vec<String>)>> = const { RefCell::new(Vec::new()) };
        }

        extern "win64" fn receiver(window: usize, message: u32, wp: usize, lp: isize) -> isize {
            let (table, event, lock_handle) = match message {
                LEGACY_MESSAGE => (wp, lp as i32, 0),
                LOCKED_MESSAGE => {
                    let Some((handle, table, event)) = lock(wp, lp as u32) else {
                        return -1;
                    };
                    (table, event, handle)
                }
                _ => return DefWindowProcW(window, message, wp, lp),
            };
            let items = unsafe { (table as *const [usize; 2]).read_unaligned() };
            let paths = items
                .into_iter()
                .filter_map(|item| unsafe { item_path(item as *const u16) })
                .collect();
            RESULTS.with(|results| results.borrow_mut().push((event, paths)));
            if message == LOCKED_MESSAGE {
                SHChangeNotification_Unlock(lock_handle);
            }
            0
        }

        #[test]
        fn window_receives_matching_shell_rename_in_both_delivery_modes() {
            let name: Vec<u16> = "MeadChangeNotifyTest".encode_utf16().chain([0]).collect();
            let mut registration = [0usize; 10];
            registration[0] = 80;
            registration[1] = receiver as *const () as usize;
            registration[8] = name.as_ptr() as usize;
            assert_ne!(unsafe { RegisterClassExW(registration.as_ptr().cast()) }, 0);
            let hwnd =
                unsafe { CreateWindowExW(0, name.as_ptr(), null(), 0, 0, 0, 1, 1, 0, 0, 0, 0) };
            assert_ne!(hwnd, 0);
            let root = from_path(r"C:\MeadChangeNotifyTest").unwrap();
            let entry = [root.as_ptr() as usize, 0];
            let subscribe = |sources, message| unsafe {
                SHChangeNotifyRegister(hwnd, sources, RENAME, message, 1, entry.as_ptr().cast())
            };
            let legacy = subscribe(SHELL_LEVEL, LEGACY_MESSAGE);
            let locked = unsafe {
                super::super::NTSHChangeNotifyRegister(
                    hwnd,
                    SHELL_LEVEL,
                    RENAME,
                    LOCKED_MESSAGE,
                    1,
                    entry.as_ptr().cast(),
                )
            };
            assert_ne!(legacy, 0);
            assert_ne!(locked, 0);
            let old = c"C:\\Elsewhere\\file";
            let moved = c"C:\\MeadChangeNotifyTest\\file";
            let nested = c"C:\\MeadChangeNotifyTest\\nested\\file";
            unsafe {
                SHChangeNotify(RENAME, 1, old.as_ptr().cast(), nested.as_ptr().cast());
                SHChangeNotify(2, 1, old.as_ptr().cast(), moved.as_ptr().cast());
                SHChangeNotify(RENAME, 1, old.as_ptr().cast(), moved.as_ptr().cast());
            }
            let results = RESULTS.with(|results| results.take());
            let paths = vec![
                r"C:\Elsewhere\file".into(),
                r"C:\MeadChangeNotifyTest\file".into(),
            ];
            assert_eq!(results, [(RENAME, paths.clone()), (RENAME, paths)]);
            assert_eq!(SHChangeNotifyDeregister(legacy), 1);
            assert_eq!(DestroyWindow(hwnd), 1);
            assert_eq!(SHChangeNotifyDeregister(locked), 0);
        }

        #[test]
        fn separate_locks_keep_the_payload_alive_until_each_is_unlocked() {
            let payload = Payload::new(&[None, None], false).unwrap();
            let delivery_handle = {
                let mut notifications = NOTIFICATIONS.lock().unwrap();
                let handle = notifications.handle();
                notifications.deliveries.insert(
                    handle,
                    Delivery {
                        payload,
                        event: RENAME,
                        locks: 0,
                        sending: true,
                    },
                );
                handle
            };
            let (first, table, _) = lock(delivery_handle, GetCurrentProcessId()).unwrap();
            let (second, same_table, _) = lock(delivery_handle, GetCurrentProcessId()).unwrap();
            assert_eq!(table, same_table);
            assert_ne!(first, second);
            assert_eq!(SHChangeNotification_Unlock(delivery_handle), 0);
            NOTIFICATIONS
                .lock()
                .unwrap()
                .deliveries
                .get_mut(&delivery_handle)
                .unwrap()
                .sending = false;
            assert!(lock(delivery_handle, GetCurrentProcessId()).is_none());
            assert_eq!(SHChangeNotification_Unlock(first), 1);
            assert_eq!(SHChangeNotification_Unlock(first), 0);
            assert_eq!(
                unsafe { (table as *const [usize; 2]).read_unaligned() },
                [0; 2]
            );
            assert_eq!(SHChangeNotification_Unlock(second), 1);
            assert!(
                !NOTIFICATIONS
                    .lock()
                    .unwrap()
                    .deliveries
                    .contains_key(&delivery_handle)
            );
        }

        #[test]
        fn x86_delivery_uses_two_32_bit_pidl_pointers() {
            let path = r"C:\MeadChangeNotifyTest\file";
            let payload = Payload::new(&[None, from_path(path)], true).unwrap();
            let table = u32::try_from(payload.address()).unwrap();
            let [first, second] = unsafe { (table as *const [u32; 2]).read_unaligned() };
            assert_eq!(first, 0);
            assert_eq!(
                unsafe { item_path(second as *const u16) }.as_deref(),
                Some(path)
            );
        }
    }
}
