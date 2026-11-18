//! Guest console plumbing — milestone 3.
//!
//! Guests see pseudo handles (`HSTD_*`); writes arrive as UTF-16 slices and
//! are tunnelled to the host process's real stdout/stderr as UTF-8. Input is
//! read from the host's stdin. This is the model `diskpart` (and later
//! `cmd.exe`) drives; richer screen-buffer emulation (cursor/attributes) can
//! grow behind the same surface without changing the winapi layer's contract.
//!
//! Newline handling: guest text passes through byte-for-byte (UTF-16 → UTF-8),
//! including `\r` and `\n`, so the host console decides interpretation.

use std::io::Write;
use std::sync::Mutex;

use mead_rt as rt;
/// Guest handle tokens for the three standard streams.
pub const HSTD_INPUT: usize = 0x0001_0001;
pub const HSTD_OUTPUT: usize = 0x0001_0002;
pub const HSTD_ERROR: usize = 0x0001_0003;

/// Is this token a console output standard handle?
pub fn is_std_output(handle: usize) -> bool {
    handle == HSTD_OUTPUT
}

/// Is this token a console input standard handle?
pub fn is_std_input(handle: usize) -> bool {
    handle == HSTD_INPUT
}

static OUT: Mutex<()> = Mutex::new(());

/// Write raw guest UTF-16 console text to the host stdout (CRLF optional).
pub fn write_stdout(text16: &[u16]) {
    let text = utf16_to_string(text16);
    let _guard = OUT.lock().unwrap();
    let out = std::io::stdout();
    let mut out = out.lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Write raw guest UTF-16 console text to the host stderr.
pub fn write_stderr(text16: &[u16]) {
    let text = utf16_to_string(text16);
    let _guard = OUT.lock().unwrap();
    let err = std::io::stderr();
    let mut err = err.lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

/// Write already-encoded host text to the guest stdout channel.
pub fn write_text_stdout(text: &str) {
    let _guard = OUT.lock().unwrap();
    let out = std::io::stdout();
    let mut out = out.lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Read a line (UTF-16 code units, without terminator) from host stdin.
/// `None` on EOF.
pub fn read_line_stdin() -> Option<Vec<u16>> {
    use std::io::BufRead;
    let mut utf8 = String::new();
    let n = std::io::stdin().lock().read_line(&mut utf8).ok()?;
    if n == 0 {
        return None;
    }
    let mut wide: Vec<u16> = utf8.trim_end_matches('\n').encode_utf16().collect();
    // A Windows console returns \r\n; a pipe may carry \r only.
    if wide.last() == Some(&(b'\r' as u16)) {
        wide.pop();
    }
    Some(wide)
}

/// Convert a UTF-16 guest buffer at `ptr` with `len` code units.
pub fn utf16_to_string(wide: &[u16]) -> String {
    String::from_utf16_lossy(wide)
}

/// The console emulator singleton (stateful bits like pending input parts).
struct State;

static STATE: Mutex<State> = Mutex::new(State);

#[allow(dead_code)]
fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut guard = STATE.lock().unwrap();
    f(&mut guard)
}

/// One-time init log, so `mead run` narrates console attach.
pub fn attach() {
    rt::log(format_args!(
        "console attached: stdio routed to host process (in=out-of-band streaming)"
    ));
}
