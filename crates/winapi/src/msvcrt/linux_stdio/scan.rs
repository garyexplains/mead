//! Streaming narrow scanf conversions for guest FILE objects.

use super::{fgetc, set_errno, ungetc, FileAccess};

struct Input {
    stream: usize,
    next: Option<i32>,
}

impl Input {
    fn peek(&mut self) -> i32 {
        *self.next.get_or_insert_with(|| fgetc(self.stream))
    }

    fn take(&mut self) -> u8 {
        let byte = self.peek() as u8;
        self.next = None;
        byte
    }

    fn skip_space(&mut self) {
        while self.peek() >= 0 && (self.peek() as u8).is_ascii_whitespace() {
            self.take();
        }
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if let Some(byte) = self.next.filter(|&byte| byte >= 0) {
            ungetc(byte, self.stream);
        }
    }
}

pub(crate) unsafe extern "win64" fn stdio_common_vfscanf(
    options: u64,
    stream: usize,
    format: *const u8,
    locale: usize,
    arguments: usize,
) -> i32 {
    if stream == 0 || format.is_null() || arguments == 0 || locale != 0 {
        set_errno(22);
        return -1;
    }
    let format = unsafe { std::ffi::CStr::from_ptr(format.cast()) }.to_bytes();
    let _access = FileAccess::new(stream);
    if format.is_empty() {
        return 0;
    }
    let mut input = Input { stream, next: None };
    let mut format = format.iter().copied().peekable();
    let mut argument = arguments as *const usize;
    let mut assigned = 0;
    let mut conversions = 0;
    while let Some(byte) = format.next() {
        if byte.is_ascii_whitespace() {
            input.skip_space();
            continue;
        }
        if byte != b'%' || format.peek() == Some(&b'%') {
            if byte == b'%' {
                format.next();
            }
            if input.peek() != i32::from(byte) {
                break;
            }
            input.take();
            continue;
        }
        let suppress = format.next_if_eq(&b'*').is_some();
        let mut width = 0usize;
        while let Some(digit) = format.next_if(u8::is_ascii_digit) {
            width = width
                .saturating_mul(10)
                .saturating_add(usize::from(digit - b'0'));
        }
        let mut size = 4;
        let mut modified = false;
        if format.next_if_eq(&b'h').is_some() {
            modified = true;
            size = if format.next_if_eq(&b'h').is_some() {
                1
            } else {
                2
            };
        } else if format.next_if_eq(&b'l').is_some() {
            modified = true;
            if format.next_if_eq(&b'l').is_some() {
                size = 8;
            }
        }
        let Some(specifier @ (b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b's' | b'c')) =
            format.next()
        else {
            break;
        };
        if specifier != b'c' {
            input.skip_space();
        }
        if width == 0 {
            width = if specifier == b'c' { 1 } else { usize::MAX };
        }
        if matches!(specifier, b's' | b'c') {
            if modified {
                break;
            }
            let mut data = Vec::new();
            while width != 0
                && input.peek() >= 0
                && (specifier == b'c' || !(input.peek() as u8).is_ascii_whitespace())
            {
                data.push(input.take());
                width -= 1;
            }
            if data.is_empty() || (specifier == b'c' && width != 0) {
                break;
            }
            if !suppress {
                let output = unsafe { argument.read_unaligned() } as *mut u8;
                argument = unsafe { argument.add(1) };
                let terminator = usize::from(specifier == b's');
                if options & 1 != 0 {
                    let capacity = unsafe { argument.cast::<u32>().read_unaligned() } as usize;
                    argument = unsafe { argument.add(1) };
                    if capacity < data.len() + terminator {
                        if capacity != 0 && !output.is_null() {
                            unsafe { output.write(0) };
                        }
                        break;
                    }
                }
                if output.is_null() {
                    break;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len());
                    if terminator != 0 {
                        output.add(data.len()).write(0);
                    }
                }
                assigned += 1;
            }
        } else {
            let negative = input.peek() == i32::from(b'-');
            if matches!(input.peek(), 43 | 45) {
                input.take();
                width -= 1;
            }
            let mut radix = match specifier {
                b'o' => 8,
                b'x' | b'X' => 16,
                _ => 10,
            };
            let mut digits = 0;
            if width > 0 && input.peek() == i32::from(b'0') {
                input.take();
                width -= 1;
                digits = 1;
                if specifier == b'i' {
                    radix = 8;
                }
                if width > 0
                    && matches!(input.peek(), 88 | 120)
                    && matches!(specifier, b'i' | b'x' | b'X')
                {
                    input.take();
                    width -= 1;
                    radix = 16;
                    digits = 0;
                }
            }
            let mut value = 0u64;
            while width != 0 && input.peek() >= 0 {
                let Some(digit) = char::from(input.peek() as u8).to_digit(radix) else {
                    break;
                };
                value = value
                    .wrapping_mul(u64::from(radix))
                    .wrapping_add(u64::from(digit));
                input.take();
                width -= 1;
                digits += 1;
            }
            if digits == 0 {
                break;
            }
            if !suppress {
                let output = unsafe { argument.read_unaligned() } as *mut u8;
                argument = unsafe { argument.add(1) };
                if output.is_null() {
                    break;
                }
                if negative {
                    value = value.wrapping_neg();
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), output, size)
                };
                assigned += 1;
            }
        }
        conversions += 1;
    }
    if conversions == 0 && input.next == Some(-1) {
        -1
    } else {
        assigned
    }
}

#[test]
fn stream_scan_stops_before_the_next_unmatched_byte() {
    let stream = super::tmpfile();
    assert_ne!(stream, 0);
    assert_eq!(super::write_text(stream, b"  0x2a:hello!"), Some(13));
    assert_eq!(super::fseek(stream, 0, 0), 0);
    let mut number = 0i32;
    let mut text = [0u8; 6];
    let args = [
        &mut number as *mut i32 as usize,
        text.as_mut_ptr() as usize,
        text.len(),
    ];
    let count = unsafe {
        stdio_common_vfscanf(
            1,
            stream,
            c"%i:%5s".as_ptr().cast(),
            0,
            args.as_ptr() as usize,
        )
    };
    assert_eq!(count, 2);
    assert_eq!(number, 42);
    assert_eq!(&text, b"hello\0");
    assert_eq!(fgetc(stream), i32::from(b'!'));
    assert_eq!(super::close(stream), Some(0));
}
