//! Input method context management for Windows guests.

#[cfg(windows)]
macro_rules! native_imm {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty;)+) => {
        mod native {
            #[link(name = "imm32")]
            unsafe extern "system" {
                $(pub(super) fn $name($($arg: $ty),*) -> $out;)+
            }
        }

        $(pub unsafe extern "win64" fn $name($($arg: $ty),*) -> $out {
            let result = unsafe { native::$name($($arg),*) };
            super::refresh_guest_tls_after_host_call();
            result
        })+
    }
}

#[cfg(windows)]
native_imm! {
    ImmCreateContext() -> usize;
    ImmDestroyContext(context: usize) -> i32;
    ImmGetContext(window: usize) -> usize;
    ImmReleaseContext(window: usize, context: usize) -> i32;
    ImmAssociateContext(window: usize, context: usize) -> usize;
    ImmAssociateContextEx(window: usize, context: usize, flags: u32) -> i32;
    ImmGetOpenStatus(context: usize) -> i32;
    ImmSetOpenStatus(context: usize, open: i32) -> i32;
    ImmGetConversionStatus(context: usize, conversion: *mut u32, sentence: *mut u32) -> i32;
    ImmSetConversionStatus(context: usize, conversion: u32, sentence: u32) -> i32;
    ImmGetCompositionWindow(context: usize, form: *mut [u32; 7]) -> i32;
    ImmSetCompositionWindow(context: usize, form: *const [u32; 7]) -> i32;
    ImmGetCandidateWindow(context: usize, index: u32, form: *mut [u32; 8]) -> i32;
    ImmSetCandidateWindow(context: usize, form: *const [u32; 8]) -> i32;
    ImmGetStatusWindowPos(context: usize, position: *mut [i32; 2]) -> i32;
    ImmSetStatusWindowPos(context: usize, position: *const [i32; 2]) -> i32;
    ImmGetCompositionFontA(context: usize, font: *mut [u8; 60]) -> i32;
    ImmSetCompositionFontA(context: usize, font: *const [u8; 60]) -> i32;
    ImmGetCompositionFontW(context: usize, font: *mut [u8; 92]) -> i32;
    ImmSetCompositionFontW(context: usize, font: *const [u8; 92]) -> i32;
    ImmIsIME(layout: usize) -> i32;
    ImmGetVirtualKey(window: usize) -> u32;
    ImmGetDefaultIMEWnd(window: usize) -> usize;
    ImmGetCompositionStringW(context: usize, index: u32, output: *mut u8, capacity: u32) -> i32;
    ImmSetCompositionStringW(context: usize, index: u32, composition: *const u8, composition_size: u32, reading: *const u8, reading_size: u32) -> i32;
    ImmNotifyIME(context: usize, action: u32, index: u32, value: u32) -> i32;
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::sync::{
        LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::super::{GetFocus, SendMessageW, WINDOWS, is_descendant};
    use crate::kernel32::GetCurrentThreadId;

    const CHILDREN: u32 = 1;
    const DEFAULT: u32 = 0x10;
    const IGNORE_NO_CONTEXT: u32 = 0x20;
    const INVALID_HANDLE: u32 = 6;
    const INVALID_PARAMETER: u32 = 87;
    const INVALID_WINDOW: u32 = 1400;

    #[derive(Default)]
    struct Context {
        thread: u32,
        open: bool,
        conversion: u32,
        sentence: u32,
        composition: Option<[u32; 7]>,
        composing_text: Option<Vec<u8>>,
        composing_reading: Option<Vec<u8>>,
        result_text: Option<Vec<u8>>,
        result_reading: Option<Vec<u8>>,
        font: Option<[u8; 92]>,
        candidates: [Option<[u32; 8]>; 4],
        status_position: Option<[i32; 2]>,
    }

    #[derive(Default)]
    struct State {
        contexts: HashMap<usize, Context>,
        defaults: HashMap<u32, usize>,
        default_windows: HashMap<u32, usize>,
        associations: HashMap<usize, (u32, usize)>,
    }

    static CONTEXTS: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
    static NEXT: AtomicUsize = AtomicUsize::new(0x100b_0000);

    struct ThreadContexts(u32);

    impl Drop for ThreadContexts {
        fn drop(&mut self) {
            let mut state = CONTEXTS.lock().unwrap();
            state.defaults.remove(&self.0);
            state.associations.retain(|_, (owner, _)| *owner != self.0);
            state.contexts.retain(|_, context| context.thread != self.0);
            let ime = state.default_windows.remove(&self.0);
            drop(state);
            if let Some(ime) = ime {
                // A thread-local destructor cannot dispatch Win32 messages,
                // which may touch other thread-local state already destroyed.
                WINDOWS.lock().unwrap().retain(|window| window.hwnd != ime);
                super::super::GUEST_WINDOW_PROCS.lock().unwrap()
                    .retain(|(window, _)| *window != ime);
                super::super::MESSAGE_QUEUE.lock().unwrap()
                    .retain(|message| message.hwnd != ime);
            }
        }
    }

    thread_local! {
        static THREAD: ThreadContexts = {
            let thread = GetCurrentThreadId();
            let mut state = CONTEXTS.lock().unwrap();
            let context = state.create(thread);
            state.defaults.insert(thread, context);
            ThreadContexts(thread)
        };
    }

    pub(crate) fn register_thread() {
        THREAD.with(|_| {});
    }

    pub(crate) fn forget(window: usize) {
        let mut state = CONTEXTS.lock().unwrap();
        state.associations.remove(&window);
        state.default_windows.retain(|_, ime| *ime != window);
    }

    impl State {
        fn create(&mut self, thread: u32) -> usize {
            let handle = NEXT.fetch_add(1, Ordering::Relaxed);
            self.contexts.insert(
                handle,
                Context {
                    thread,
                    ..Context::default()
                },
            );
            handle
        }

        fn get(&self, window: usize, owner: u32) -> usize {
            self.associations
                .get(&window)
                .map(|&(_, context)| context)
                .or_else(|| self.defaults.get(&owner).copied())
                .unwrap_or(0)
        }
    }

    fn fail(error: u32) -> usize {
        mead_rt::set_guest_last_error(error);
        0
    }

    pub extern "win64" fn ImmCreateContext() -> usize {
        register_thread();
        CONTEXTS.lock().unwrap().create(GetCurrentThreadId())
    }

    pub extern "win64" fn ImmDestroyContext(context: usize) -> i32 {
        let thread = GetCurrentThreadId();
        let mut state = CONTEXTS.lock().unwrap();
        if state.defaults.get(&thread) == Some(&context)
            || !state
                .contexts
                .get(&context)
                .is_some_and(|entry| entry.thread == thread)
        {
            return fail(INVALID_HANDLE) as i32;
        }
        state.contexts.remove(&context);
        state
            .associations
            .retain(|_, (_, handle)| *handle != context);
        1
    }

    fn window_context(window: usize) -> Option<usize> {
        let windows = WINDOWS.lock().unwrap();
        let owner = windows
            .iter()
            .find(|entry| entry.hwnd == window)?
            .owner_thread;
        Some(CONTEXTS.lock().unwrap().get(window, owner))
    }

    unsafe extern "win64" fn ime_window_proc(
        window: usize, message: u32, command: usize, data: isize,
    ) -> isize {
        if message == 0x0283 { // WM_IME_CONTROL
            let focus = GetFocus();
            let context = window_context(focus).filter(|&context| context != 0)
                .or_else(|| CONTEXTS.lock().unwrap().defaults.get(&GetCurrentThreadId()).copied())
                .unwrap_or(0);
            let result = unsafe {
                match command {
                    7 => {
                        let form = data as *mut [u32; 8];
                        if form.is_null() { return 1; }
                        let index = form.cast::<u32>().read_unaligned();
                        ImmGetCandidateWindow(context, index, form)
                    }
                    8 => ImmSetCandidateWindow(context, data as *const [u32; 8]),
                    9 => ImmGetCompositionFontW(context, data as *mut [u8; 92]),
                    10 => ImmSetCompositionFontW(context, data as *const [u8; 92]),
                    11 => ImmGetCompositionWindow(context, data as *mut [u32; 7]),
                    12 => ImmSetCompositionWindow(context, data as *const [u32; 7]),
                    15 => ImmGetStatusWindowPos(context, data as *mut [i32; 2]),
                    16 => ImmSetStatusWindowPos(context, data as *const [i32; 2]),
                    _ => 0,
                }
            };
            return isize::from(result == 0);
        }
        super::super::DefWindowProcW(window, message, command, data)
    }

    pub extern "win64" fn ImmGetDefaultIMEWnd(window: usize) -> usize {
        use super::super::{CreateWindowExW, SetWindowLongPtrW, HWND_MESSAGE};

        let thread = GetCurrentThreadId();
        let owner = if window == 0 {
            thread
        } else {
            let windows = WINDOWS.lock().unwrap();
            let Some(entry) = windows.iter().find(|entry| entry.hwnd == window) else {
                return fail(INVALID_WINDOW);
            };
            entry.owner_thread
        };
        if let Some(ime) = CONTEXTS.lock().unwrap().default_windows.get(&owner).copied() {
            return ime;
        }
        if owner != thread {
            return 0;
        }
        let class = [83u16, 84, 65, 84, 73, 67, 0]; // STATIC
        let ime = unsafe {
            CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 0, 0,
                            HWND_MESSAGE, 0, 0, 0)
        };
        if ime != 0 {
            SetWindowLongPtrW(ime, -4, ime_window_proc as *const () as isize);
            CONTEXTS.lock().unwrap().default_windows.insert(thread, ime);
        }
        ime
    }

    pub extern "win64" fn ImmGetContext(window: usize) -> usize {
        window_context(window).unwrap_or_else(|| fail(INVALID_WINDOW))
    }

    pub extern "win64" fn ImmReleaseContext(window: usize, context: usize) -> i32 {
        let windows = WINDOWS.lock().unwrap();
        i32::from(
            windows.iter().any(|entry| entry.hwnd == window)
                && CONTEXTS.lock().unwrap().contexts.contains_key(&context),
        )
    }

    fn associate(window: usize, context: usize, flags: u32) -> Result<usize, u32> {
        if !matches!(flags, 0 | CHILDREN | DEFAULT | IGNORE_NO_CONTEXT) {
            return Err(INVALID_PARAMETER);
        }
        let thread = GetCurrentThreadId();
        let focused = GetFocus();
        let windows = WINDOWS.lock().unwrap();
        let Some(entry) = windows
            .iter()
            .find(|entry| entry.hwnd == window && !entry.destroying)
        else {
            return Err(INVALID_WINDOW);
        };
        let mut state = CONTEXTS.lock().unwrap();
        let owner = entry.owner_thread;
        let context = if flags == DEFAULT {
            if owner != thread {
                return Err(INVALID_HANDLE);
            }
            state.defaults.get(&owner).copied().ok_or(INVALID_HANDLE)?
        } else if context != 0
            && (owner != thread
                || !state
                    .contexts
                    .get(&context)
                    .is_some_and(|data| data.thread == thread))
        {
            return Err(INVALID_HANDLE);
        } else {
            context
        };

        let mut activation = None;
        let mut previous = 0;
        let mut update = |hwnd| {
            previous = state.get(hwnd, owner);
            if flags == IGNORE_NO_CONTEXT && previous == 0 {
                return;
            }
            state.associations.insert(hwnd, (owner, context));
            if previous != context && hwnd == focused && owner == thread {
                activation = Some(previous);
            }
        };
        if flags == CHILDREN {
            for child in windows.iter().filter(|child| {
                child.owner_thread == owner
                    && !child.destroying
                    && is_descendant(&windows, window, child.hwnd)
            }) {
                update(child.hwnd);
            }
        } else {
            update(window);
        }
        drop(state);
        drop(windows);
        if let Some(old) = activation {
            if old != 0 {
                SendMessageW(focused, 0x0281, 0, 0); // WM_IME_SETCONTEXT
            }
            if context != 0 && GetFocus() == focused && window_context(focused) == Some(context) {
                SendMessageW(focused, 0x0281, 1, 0);
            }
        }
        Ok(previous)
    }

    pub extern "win64" fn ImmAssociateContext(window: usize, context: usize) -> usize {
        associate(window, context, 0).unwrap_or_else(fail)
    }

    pub extern "win64" fn ImmAssociateContextEx(window: usize, context: usize, flags: u32) -> i32 {
        match associate(window, context, flags) {
            Ok(_) => 1,
            Err(error) => fail(error) as i32,
        }
    }

    pub extern "win64" fn ImmGetOpenStatus(context: usize) -> i32 {
        CONTEXTS
            .lock()
            .unwrap()
            .contexts
            .get(&context)
            .map_or(0, |entry| i32::from(entry.open))
    }

    fn notify(context: usize, code: usize, detail: isize) {
        let focus = GetFocus();
        if focus != 0 && window_context(focus) == Some(context) {
            SendMessageW(focus, 0x0282, code, detail); // WM_IME_NOTIFY
        }
    }

    pub extern "win64" fn ImmSetOpenStatus(context: usize, open: i32) -> i32 {
        let mut state = CONTEXTS.lock().unwrap();
        let Some(entry) = state
            .contexts
            .get_mut(&context)
            .filter(|entry| entry.thread == GetCurrentThreadId())
        else {
            return fail(INVALID_HANDLE) as i32;
        };
        let open = open != 0;
        let changed = std::mem::replace(&mut entry.open, open) != open;
        drop(state);
        if changed {
            notify(context, 8, 0); // IMN_SETOPENSTATUS
        }
        1
    }

    pub unsafe extern "win64" fn ImmGetConversionStatus(
        context: usize,
        conversion: *mut u32,
        sentence: *mut u32,
    ) -> i32 {
        let state = CONTEXTS.lock().unwrap();
        let Some(entry) = state.contexts.get(&context) else {
            return fail(INVALID_HANDLE) as i32;
        };
        if !conversion.is_null() {
            unsafe { conversion.write_unaligned(entry.conversion) };
        }
        if !sentence.is_null() {
            unsafe { sentence.write_unaligned(entry.sentence) };
        }
        1
    }

    pub extern "win64" fn ImmSetConversionStatus(
        context: usize,
        conversion: u32,
        sentence: u32,
    ) -> i32 {
        let mut state = CONTEXTS.lock().unwrap();
        let Some(entry) = state
            .contexts
            .get_mut(&context)
            .filter(|entry| entry.thread == GetCurrentThreadId())
        else {
            return fail(INVALID_HANDLE) as i32;
        };
        let conversion_changed = std::mem::replace(&mut entry.conversion, conversion) != conversion;
        let sentence_changed = std::mem::replace(&mut entry.sentence, sentence) != sentence;
        drop(state);
        if conversion_changed {
            notify(context, 6, 0); // IMN_SETCONVERSIONMODE
        }
        if sentence_changed {
            notify(context, 7, 0); // IMN_SETSENTENCEMODE
        }
        1
    }

    unsafe fn get_context_value<T: Copy>(
        context: usize,
        output: *mut T,
        field: impl FnOnce(&Context) -> Option<T>,
    ) -> i32 {
        if output.is_null() {
            return 0;
        }
        let state = CONTEXTS.lock().unwrap();
        let Some(position) = state.contexts.get(&context).and_then(field) else {
            return 0;
        };
        unsafe { output.write_unaligned(position) };
        1
    }

    fn set_context_value(
        context: usize,
        store: impl FnOnce(&mut Context),
        notification: usize,
        detail: isize,
    ) -> i32 {
        let mut state = CONTEXTS.lock().unwrap();
        let Some(entry) = state
            .contexts
            .get_mut(&context)
            .filter(|entry| entry.thread == GetCurrentThreadId())
        else {
            return fail(INVALID_HANDLE) as i32;
        };
        store(entry);
        drop(state);
        notify(context, notification, detail);
        1
    }

    pub unsafe extern "win64" fn ImmGetCompositionWindow(
        context: usize,
        form: *mut [u32; 7],
    ) -> i32 {
        unsafe { get_context_value(context, form, |entry| entry.composition) }
    }

    pub unsafe extern "win64" fn ImmSetCompositionWindow(
        context: usize,
        form: *const [u32; 7],
    ) -> i32 {
        if form.is_null() {
            return 0;
        }
        let position = unsafe { form.read_unaligned() };
        set_context_value(context, |entry| entry.composition = Some(position), 0x0b, 0)
    }

    pub unsafe extern "win64" fn ImmGetCandidateWindow(
        context: usize,
        index: u32,
        form: *mut [u32; 8],
    ) -> i32 {
        unsafe {
            get_context_value(context, form, |entry| {
                entry.candidates.get(index as usize).copied().flatten()
            })
        }
    }

    pub unsafe extern "win64" fn ImmSetCandidateWindow(
        context: usize,
        form: *const [u32; 8],
    ) -> i32 {
        if form.is_null() {
            return 0;
        }
        let position = unsafe { form.read_unaligned() };
        let index = position[0] as usize;
        if index >= 4 {
            return 0;
        }
        set_context_value(
            context,
            |entry| entry.candidates[index] = Some(position),
            9,
            1 << index,
        )
    }

    pub unsafe extern "win64" fn ImmGetStatusWindowPos(
        context: usize,
        position: *mut [i32; 2],
    ) -> i32 {
        unsafe { get_context_value(context, position, |entry| entry.status_position) }
    }

    pub unsafe extern "win64" fn ImmSetStatusWindowPos(
        context: usize,
        position: *const [i32; 2],
    ) -> i32 {
        if position.is_null() {
            return fail(INVALID_HANDLE) as i32;
        }
        let position = unsafe { position.read_unaligned() };
        set_context_value(
            context,
            |entry| entry.status_position = Some(position),
            0x0c,
            0,
        )
    }

    const FONT_FIELDS: usize = 28;
    const FACE_LENGTH: usize = 32;

    fn font_to_ansi(font: [u8; 92]) -> [u8; 60] {
        let units: Vec<_> = font[FONT_FIELDS..]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        let face = String::from_utf16_lossy(&units);
        let mut size = face.len().min(FACE_LENGTH - 1);
        while !face.is_char_boundary(size) {
            size -= 1;
        }
        let mut ansi = [0; 60];
        ansi[..FONT_FIELDS].copy_from_slice(&font[..FONT_FIELDS]);
        ansi[FONT_FIELDS..FONT_FIELDS + size].copy_from_slice(&face.as_bytes()[..size]);
        ansi
    }

    fn font_to_wide(font: [u8; 60]) -> [u8; 92] {
        let name = &font[FONT_FIELDS..];
        let length = name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len());
        let face = String::from_utf8_lossy(&name[..length]);
        let mut wide = [0; 92];
        wide[..FONT_FIELDS].copy_from_slice(&font[..FONT_FIELDS]);
        let mut written = 0;
        for ch in face.chars() {
            let mut buffer = [0; 2];
            let units = ch.encode_utf16(&mut buffer);
            if written + units.len() >= FACE_LENGTH {
                break;
            }
            for &unit in units.iter() {
                let offset = FONT_FIELDS + written * 2;
                wide[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
                written += 1;
            }
        }
        wide
    }

    pub unsafe extern "win64" fn ImmGetCompositionFontA(
        context: usize,
        font: *mut [u8; 60],
    ) -> i32 {
        unsafe { get_context_value(context, font, |entry| entry.font.map(font_to_ansi)) }
    }

    pub unsafe extern "win64" fn ImmGetCompositionFontW(
        context: usize,
        font: *mut [u8; 92],
    ) -> i32 {
        unsafe { get_context_value(context, font, |entry| entry.font) }
    }

    pub unsafe extern "win64" fn ImmSetCompositionFontA(
        context: usize,
        font: *const [u8; 60],
    ) -> i32 {
        if font.is_null() {
            return 0;
        }
        let wide = font_to_wide(unsafe { font.read_unaligned() });
        set_context_value(context, |entry| entry.font = Some(wide), 0x0a, 0)
    }

    pub unsafe extern "win64" fn ImmSetCompositionFontW(
        context: usize,
        font: *const [u8; 92],
    ) -> i32 {
        if font.is_null() {
            return 0;
        }
        let wide = unsafe { font.read_unaligned() };
        set_context_value(context, |entry| entry.font = Some(wide), 0x0a, 0)
    }

    const COMP_STRING: u32 = 0x8;
    const COMP_READING: u32 = 0x1;
    const RESULT_STRING: u32 = 0x800;
    const RESULT_READING: u32 = 0x200;

    pub unsafe extern "win64" fn ImmGetCompositionStringW(
        context: usize, index: u32, output: *mut u8, capacity: u32,
    ) -> i32 {
        let state = CONTEXTS.lock().unwrap();
        let Some(entry) = state.contexts.get(&context) else { return -2 };
        let data = match index {
            COMP_STRING => entry.composing_text.as_deref(),
            COMP_READING => entry.composing_reading.as_deref(),
            RESULT_STRING => entry.result_text.as_deref(),
            RESULT_READING => entry.result_reading.as_deref(),
            0x80 => return entry.composing_text.as_ref().map_or(-1, |text| (text.len() / 2) as i32),
            0x100 => return if entry.composing_text.is_some() { 0 } else { -1 },
            _ => return -1,
        };
        let Some(data) = data else { return -1 };
        if capacity == 0 {
            return data.len() as i32;
        }
        if output.is_null() {
            return -2;
        }
        let count = data.len().min((capacity as usize) & !1);
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), output, count) };
        count as i32
    }

    fn deliver_composition(context: usize, message: u32, flags: u32) {
        let focus = GetFocus();
        if focus != 0 && window_context(focus) == Some(context) {
            SendMessageW(focus, message, 0, flags as isize);
        }
    }

    pub unsafe extern "win64" fn ImmSetCompositionStringW(
        context: usize, index: u32, composition: *const u8, composition_size: u32,
        reading: *const u8, reading_size: u32,
    ) -> i32 {
        if index != (COMP_STRING | COMP_READING)
            || (composition.is_null() && reading.is_null())
            || (composition.is_null() && composition_size != 0)
            || (reading.is_null() && reading_size != 0)
            || (composition_size | reading_size) & 1 != 0
            || composition_size > i32::MAX as u32 || reading_size > i32::MAX as u32
        {
            return fail(INVALID_PARAMETER) as i32;
        }
        let mut state = CONTEXTS.lock().unwrap();
        let Some(entry) = state.contexts.get_mut(&context)
            .filter(|entry| entry.thread == GetCurrentThreadId()) else {
            return fail(INVALID_HANDLE) as i32;
        };
        let start = entry.composing_text.is_none() && entry.composing_reading.is_none();
        let mut flags = 0;
        for (pointer, length, slot, flag) in [
            (composition, composition_size, &mut entry.composing_text, COMP_STRING),
            (reading, reading_size, &mut entry.composing_reading, COMP_READING),
        ] {
            if !pointer.is_null() {
                *slot = Some(unsafe { std::slice::from_raw_parts(pointer, length as usize) }.to_vec());
                flags |= flag;
            }
        }
        entry.result_text = None;
        entry.result_reading = None;
        drop(state);
        if start {
            deliver_composition(context, 0x010d, 0); // WM_IME_STARTCOMPOSITION
        }
        deliver_composition(context, 0x010f, flags); // WM_IME_COMPOSITION
        1
    }

    pub extern "win64" fn ImmNotifyIME(context: usize, action: u32, index: u32, _value: u32) -> i32 {
        if action != 0x15 || !matches!(index, 1 | 4) { // NI_COMPOSITIONSTR, CPS_COMPLETE/CANCEL
            return fail(INVALID_PARAMETER) as i32;
        }
        let mut state = CONTEXTS.lock().unwrap();
        let Some(entry) = state.contexts.get_mut(&context)
            .filter(|entry| entry.thread == GetCurrentThreadId()) else {
            return fail(INVALID_HANDLE) as i32;
        };
        let text = entry.composing_text.take();
        let reading = entry.composing_reading.take();
        if text.is_none() && reading.is_none() {
            return 1;
        }
        let mut flags = 0;
        if index == 1 {
            entry.result_text = text;
            entry.result_reading = reading;
            if entry.result_text.is_some() { flags |= RESULT_STRING; }
            if entry.result_reading.is_some() { flags |= RESULT_READING; }
        }
        drop(state);
        deliver_composition(context, 0x010f, flags);
        deliver_composition(context, 0x010e, 0); // WM_IME_ENDCOMPOSITION
        1
    }

    pub extern "win64" fn ImmGetVirtualKey(_window: usize) -> u32 {
        // Guest-supplied composition does not intercept key input. There is no
        // original key to recover from the host keyboard message stream.
        0xe5 // VK_PROCESSKEY
    }

    pub extern "win64" fn ImmIsIME(_layout: usize) -> i32 {
        // The Linux backend has no registered Windows IME keyboard layouts.
        0
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::user32::{CreateWindowExW, DestroyWindow};

    #[test]
    fn default_ime_window_routes_composition_form_messages() {
        std::thread::spawn(|| {
            let target = window(0);
            let ime = ImmGetDefaultIMEWnd(target);
            assert_ne!(ime, 0);
            assert_eq!(ime, ImmGetDefaultIMEWnd(0));
            assert_eq!(crate::user32::IsWindowVisible(ime), 0);
            let form = [2u32, 10, 20, 0, 0, 200, 100];
            assert_eq!(crate::user32::SendMessageW(ime, 0x0283, 12, form.as_ptr() as isize), 0);
            let mut result = [0; 7];
            assert_eq!(crate::user32::SendMessageW(ime, 0x0283, 11, result.as_mut_ptr() as isize), 0);
            assert_eq!(result, form);
            assert_eq!(DestroyWindow(target), 1);
            ime
        }).join().map(|ime| assert_eq!(crate::user32::IsWindow(ime), 0)).unwrap();
    }

    #[test]
    fn composition_result_preserves_utf16_bytes_without_a_terminator() {
        let context = ImmCreateContext();
        let text: Vec<_> = "日本".encode_utf16().collect();
        let mut out = [0u16; 3];
        unsafe {
            assert_eq!(ImmGetCompositionStringW(context, 8, std::ptr::null_mut(), 0), -1);
            assert_eq!(ImmSetCompositionStringW(context, 9, text.as_ptr().cast(), 4,
                                                std::ptr::null(), 0), 1);
            assert_eq!(ImmGetCompositionStringW(context, 0x80, std::ptr::null_mut(), 0), 2);
            assert_eq!(ImmNotifyIME(context, 0x15, 1, 0), 1);
            assert_eq!(ImmGetCompositionStringW(context, 8, std::ptr::null_mut(), 0), -1);
            assert_eq!(ImmGetCompositionStringW(context, 0x800, out.as_mut_ptr().cast(), 6), 4);
        }
        assert_eq!(&out[..2], &text);
        assert_eq!(ImmDestroyContext(context), 1);
    }

    fn window(parent: usize) -> usize {
        let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                if parent == 0 { 0 } else { 0x4000_0000 },
                0,
                0,
                16,
                16,
                parent,
                0,
                0,
                0,
            )
        };
        assert_ne!(hwnd, 0);
        hwnd
    }

    #[test]
    fn imm_context_association_children_and_status() {
        let parent = window(0);
        let child = window(parent);
        let default = ImmGetContext(parent);
        assert_ne!(default, 0);
        assert_eq!(ImmGetContext(child), default);
        assert_eq!(ImmDestroyContext(default), 0);
        let custom = ImmCreateContext();
        assert_ne!(custom, default);
        assert_eq!(ImmAssociateContextEx(parent, custom, 1), 1);
        assert_eq!(ImmGetContext(parent), default);
        assert_eq!(ImmGetContext(child), custom);
        let late_child = window(parent);
        assert_eq!(ImmGetContext(late_child), default);

        assert_eq!(ImmSetOpenStatus(custom, 1), 1);
        assert_eq!(ImmGetOpenStatus(custom), 1);
        assert_eq!(ImmSetConversionStatus(custom, 0x19, 2), 1);
        let (mut conversion, mut sentence) = (0, 0);
        assert_eq!(
            unsafe { ImmGetConversionStatus(custom, &mut conversion, &mut sentence) },
            1
        );
        assert_eq!((conversion, sentence), (0x19, 2));

        assert_eq!(ImmAssociateContext(child, 0), custom);
        assert_eq!(ImmAssociateContextEx(child, custom, 0x20), 1);
        assert_eq!(ImmGetContext(child), 0);
        assert_eq!(ImmAssociateContextEx(child, 0, 0x10), 1);
        assert_eq!(ImmGetContext(child), default);
        assert_eq!(ImmReleaseContext(child, default), 1);
        assert_eq!(ImmDestroyContext(custom), 1);
        assert_eq!(ImmSetOpenStatus(custom, 1), 0);
        assert_eq!(DestroyWindow(parent), 1);
        assert_eq!(ImmGetContext(child), 0);
    }

    #[test]
    fn imm_context_composition_font_converts_names_without_splitting_characters() {
        let context = ImmCreateContext();
        let face = "café".as_bytes();
        let mut ansi = [0u8; 60];
        let mut wide = [0u8; 92];
        let mut returned = [0x55u8; 60];
        ansi[..28].fill(0xa5);
        ansi[28..28 + face.len()].copy_from_slice(face);
        unsafe {
            assert_eq!(ImmGetCompositionFontA(context, &mut returned), 0);
            assert_eq!(returned, [0x55; 60]);
            assert_eq!(ImmSetCompositionFontA(context, &ansi), 1);
            assert_eq!(ImmGetCompositionFontW(context, &mut wide), 1);
            assert_eq!(&wide[..28], &ansi[..28]);
            assert_eq!(&wide[28..38], &[99, 0, 97, 0, 102, 0, 0xe9, 0, 0, 0]);
            assert_eq!(ImmGetCompositionFontA(context, &mut returned), 1);
            assert_eq!(returned, ansi);
            for offset in (28..88).step_by(2) {
                wide[offset..offset + 2].copy_from_slice(&0x8336u16.to_le_bytes());
            }
            wide[88..].fill(0);
            assert_eq!(ImmSetCompositionFontW(context, &wide), 1);
            assert_eq!(ImmGetCompositionFontA(context, &mut returned), 1);
            assert_eq!(&returned[28..58], "茶".repeat(10).as_bytes());
            assert_eq!(&returned[58..], &[0; 2]);
        }
        assert_eq!(ImmDestroyContext(context), 1);
    }

    #[test]
    fn imm_context_position_queries_preserve_forms_and_unset_outputs() {
        let context = ImmCreateContext();
        let composition = [2, -12i32 as u32, 30, 1, 2, 80, 95];
        let candidate = [3, 0x80, -7i32 as u32, 4, 6, 7, 8, 9];
        let position = [-10, 20];
        let mut composition_out = [99; 7];
        let mut candidate_out = [99; 8];
        let mut position_out = [99; 2];
        unsafe {
            assert_eq!(ImmGetCompositionWindow(context, &mut composition_out), 0);
            assert_eq!(ImmGetCandidateWindow(context, 2, &mut candidate_out), 0);
            assert_eq!(ImmGetStatusWindowPos(context, &mut position_out), 0);
            assert_eq!(
                (composition_out, candidate_out, position_out),
                ([99; 7], [99; 8], [99; 2])
            );
            assert_eq!(ImmSetCompositionWindow(context, &composition), 1);
            assert_eq!(ImmSetCandidateWindow(context, &candidate), 1);
            assert_eq!(ImmSetStatusWindowPos(context, &position), 1);
            assert_eq!(ImmGetCompositionWindow(context, &mut composition_out), 1);
            assert_eq!(ImmGetCandidateWindow(context, 3, &mut candidate_out), 1);
            assert_eq!(ImmGetStatusWindowPos(context, &mut position_out), 1);
            assert_eq!(
                (composition_out, candidate_out, position_out),
                (composition, candidate, position)
            );
            assert_eq!(ImmGetCandidateWindow(context, 4, &mut candidate_out), 0);
            assert_eq!(ImmSetCandidateWindow(context, &[4; 8]), 0);
            assert_eq!(ImmGetCandidateWindow(context, 3, &mut candidate_out), 1);
            assert_eq!(candidate_out, candidate);
        }
        assert_eq!(ImmDestroyContext(context), 1);
    }

    #[test]
    fn imm_context_rejects_cross_thread_mutation_and_retires_owner_state() {
        let (send, receive) = std::sync::mpsc::channel();
        let (stop, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let hwnd = window(0);
            send.send((hwnd, ImmGetContext(hwnd))).unwrap();
            wait.recv().unwrap();
        });
        let (hwnd, context) = receive.recv().unwrap();
        assert_ne!(context, 0);
        assert_eq!(ImmGetContext(hwnd), context);
        assert_eq!(ImmSetOpenStatus(context, 1), 0);
        assert_eq!(ImmAssociateContextEx(hwnd, ImmCreateContext(), 0), 0);
        assert_eq!(ImmAssociateContext(hwnd, 0), context);
        assert_eq!(ImmGetContext(hwnd), 0);
        stop.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(ImmGetContext(hwnd), 0);
        assert_eq!(DestroyWindow(hwnd), 1);
    }
}
