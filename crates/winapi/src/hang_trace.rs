//! Opt-in paired diagnostics for calls that can stall a guest UI thread.

use std::fmt;
use std::io::{self, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub(crate) struct Span {
    id: u64,
    thread: u32,
    operation: &'static str,
    start: Instant,
}

pub(crate) fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("MEAD_TRACE_HANG").is_some_and(|v| v == "1"))
}

pub(crate) fn event(details: fmt::Arguments<'_>) {
    if enabled() {
        let thread = crate::kernel32::GetCurrentThreadId();
        let _ = writeln!(io::stderr().lock(), "[hang] tid={thread} {details}");
    }
}

impl Span {
    pub(crate) fn begin(operation: &'static str, details: fmt::Arguments<'_>) -> Option<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        if !enabled() {
            return None;
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let thread = crate::kernel32::GetCurrentThreadId();
        let _ = writeln!(
            io::stderr().lock(),
            "[hang] tid={thread} id={id} begin {operation} {details}"
        );
        Some(Self {
            id,
            thread,
            operation,
            start: Instant::now(),
        })
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        let Self {
            id,
            thread,
            operation,
            start,
        } = self;
        let elapsed = start.elapsed().as_millis();
        let _ = writeln!(
            io::stderr().lock(),
            "[hang] tid={thread} id={id} end {operation} elapsed_ms={elapsed}"
        );
    }
}
