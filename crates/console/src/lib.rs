//! Guest console plumbing — milestone 3.
//!
//! Guests see pseudo handles (`HSTD_*`); writes arrive as UTF-16 slices and
//! are tunnelled to the host process's real stdout/stderr as UTF-8. Input is
//! read from the host's stdin. This is the model `diskpart` (and later
//! `cmd.exe`) drives; richer screen-buffer emulation (cursor/attributes) can
//! grow behind the same surface without changing the winapi layer's contract.
//!
//! Redirected output passes through byte-for-byte after any UTF-16 conversion.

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

static OUT: Mutex<Option<u16>> = Mutex::new(None);

pub fn text_attributes() -> u16 {
    OUT.lock().unwrap().unwrap_or(7)
}

pub fn set_text_attributes(attributes: u16) {
    *OUT.lock().unwrap() = Some(attributes);
}

fn write_output(
    mut output: impl Write,
    bytes: &[u8],
    attributes: Option<u16>,
) -> std::io::Result<usize> {
    if let Some(attributes) = attributes.filter(|_| !bytes.is_empty()) {
        // Win32 stores colors in BGR order. ANSI uses RGB order.
        const COLORS: [u16; 8] = [0, 4, 2, 6, 1, 5, 3, 7];
        let fg = 30 + COLORS[(attributes & 7) as usize] + 60 * ((attributes >> 3) & 1);
        let bg = 40 + COLORS[((attributes >> 4) & 7) as usize] + 60 * ((attributes >> 7) & 1);
        let reverse = if attributes & 0x4000 != 0 { 7 } else { 27 };
        let underline = if attributes & 0x8000 != 0 { 4 } else { 24 };
        write!(output, "\x1b[{fg};{bg};{reverse};{underline}m")?;
        let result = output.write_all(bytes);
        let reset = output.write_all(b"\x1b[0m");
        result.and(reset)?;
    } else {
        output.write_all(bytes)?;
    }
    Ok(bytes.len())
}

pub fn write_console_bytes(stderr: bool, bytes: &[u8]) -> std::io::Result<usize> {
    write_console_stream(stderr, bytes, None, None)
}

pub fn write_console_bytes_with_mode(
    stderr: bool, bytes: &[u8], mode: u32,
) -> std::io::Result<usize> {
    write_console_stream(stderr, bytes, Some(mode), None)
}

/// Write host terminal operations using the given fill attributes.
pub fn write_console_operations(stderr: bool, bytes: &[u8], attributes: u16) -> std::io::Result<usize> {
    write_console_stream(stderr, bytes, None, Some(attributes))
}

fn literal_console_controls(bytes: &[u8], mode: u32) -> std::borrow::Cow<'_, [u8]> {
    const PROCESSED_OUTPUT: u32 = 1;
    const VT_PROCESSING: u32 = 4;
    if mode & (PROCESSED_OUTPUT | VT_PROCESSING) == (PROCESSED_OUTPUT | VT_PROCESSING) {
        return bytes.into();
    }
    let literal = |byte: u8| {
        matches!(byte, 0..=31 | 127)
            && !(mode & PROCESSED_OUTPUT != 0
                && matches!(byte, b'\x07' | b'\x08' | b'\t' | b'\n' | b'\r'))
    };
    if !bytes.iter().copied().any(literal) {
        return bytes.into();
    }
    let mut output = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        if literal(byte) {
            // Use Unicode control pictures to display a control code without
            // sending that code to the host terminal.
            let symbol = if byte == 127 { 0x2421 } else { 0x2400 + u32::from(byte) };
            output.extend_from_slice(char::from_u32(symbol).unwrap().encode_utf8(&mut [0; 4]).as_bytes());
        } else {
            output.push(byte);
        }
    }
    output.into()
}

fn write_console_stream(
    stderr: bool, bytes: &[u8], mode: Option<u32>, attributes_override: Option<u16>,
) -> std::io::Result<usize> {
    use std::io::IsTerminal;

    let attributes = OUT.lock().unwrap();
    let write = |output: &mut dyn Write, terminal: bool| {
        let data = if let Some(mode) = mode.filter(|_| terminal) {
            literal_console_controls(bytes, mode)
        } else {
            bytes.into()
        };
        write_output(output, &data, attributes_override.or(*attributes).filter(|_| terminal))
    };
    if stderr {
        let stream = std::io::stderr();
        let terminal = cfg!(target_os = "linux") && stream.is_terminal();
        write(&mut stream.lock(), terminal)?;
    } else {
        let stream = std::io::stdout();
        let terminal = cfg!(target_os = "linux") && stream.is_terminal();
        let mut stream = stream.lock();
        write(&mut stream, terminal)?;
        stream.flush()?;
    }
    Ok(bytes.len())
}

#[test]
fn terminal_controls_follow_output_mode() {
    let input = "é\x1b[31m\t\r\n".as_bytes();
    assert_eq!(literal_console_controls(input, 7).as_ref(), input);
    assert_eq!(literal_console_controls(input, 3).as_ref(), "é␛[31m\t\r\n".as_bytes());
    assert_eq!(literal_console_controls(input, 0).as_ref(), "é␛[31m␉␍␊".as_bytes());
}

/// Write raw guest UTF-16 console text to the host stdout (CRLF optional).
pub fn write_stdout(text16: &[u16]) {
    write_text_stdout(&utf16_to_string(text16));
}

/// Write raw guest UTF-16 console text to the host stderr.
pub fn write_stderr(text16: &[u16]) {
    let _ = write_console_bytes(true, utf16_to_string(text16).as_bytes());
}

/// Write already-encoded host text to the guest stdout channel.
pub fn write_text_stdout(text: &str) {
    let _ = write_console_bytes(false, text.as_bytes());
}

#[cfg(test)]
#[test]
fn console_colors_map_to_ansi_and_plain_output_stays_plain() {
    let mut output = Vec::new();
    assert_eq!(write_output(&mut output, b"abc", Some(0x801c)).unwrap(), 3);
    assert_eq!(output, b"\x1b[91;44;27;4mabc\x1b[0m");
    output.clear();
    assert_eq!(write_output(&mut output, b"abc", None).unwrap(), 3);
    assert_eq!(output, b"abc");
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
    rt::log!(format_args!(
        "console attached: stdio routed to host process (in=out-of-band streaming)"
    ));
}
