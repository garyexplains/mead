//! Internationalized domain-name conversion for Normaliz.

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Ascii,
    Unicode,
    Nameprep,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::Operation;
    use std::ffi::c_void;

    #[repr(C)]
    struct Info {
        size: i16,
        transitional_difference: i8,
        reserved_byte: i8,
        errors: u32,
        reserved: [i32; 2],
    }

    type Open = unsafe extern "C" fn(u32, *mut i32) -> *mut c_void;
    type Close = unsafe extern "C" fn(*mut c_void);
    type Convert = unsafe extern "C" fn(
        *const c_void,
        *const u16,
        i32,
        *mut u16,
        i32,
        *mut Info,
        *mut i32,
    ) -> i32;

    struct Api {
        open: Open,
        close: Close,
        ascii: Convert,
        unicode: Convert,
    }

    fn api() -> Option<&'static Api> {
        static API: std::sync::OnceLock<Option<Api>> = std::sync::OnceLock::new();
        API.get_or_init(|| {
            use super::super::unicode_character_symbol as symbol;
            Some(unsafe {
                Api {
                    open: std::mem::transmute::<usize, Open>(symbol("uidna_openUTS46")?),
                    close: std::mem::transmute::<usize, Close>(symbol("uidna_close")?),
                    ascii: std::mem::transmute::<usize, Convert>(symbol("uidna_nameToASCII")?),
                    unicode: std::mem::transmute::<usize, Convert>(symbol("uidna_nameToUnicode")?),
                }
            })
        })
        .as_ref()
    }

    struct Converter(*mut c_void, Close);
    impl Drop for Converter {
        fn drop(&mut self) {
            unsafe { (self.1)(self.0) };
        }
    }

    pub(super) unsafe fn convert(
        operation: Operation,
        flags: u32,
        source: *const u16,
        count: i32,
        output: *mut u16,
        capacity: i32,
    ) -> Result<i32, u32> {
        if flags & !3 != 0 {
            return Err(1004);
        }
        if source.is_null()
            || count < -1
            || count == 0
            || capacity < 0
            || (capacity > 0 && output.is_null())
        {
            return Err(87);
        }
        let Some(api) = api() else {
            return Err(50);
        };
        let count = if count == -1 {
            (unsafe { super::super::lstrlenW(source) }) + 1
        } else {
            count
        };
        let mut units: Vec<_> = (0..count as usize)
            .map(|index| unsafe { source.add(index).read_unaligned() })
            .collect();
        let terminated = units.last() == Some(&0);
        if terminated {
            units.pop();
        }
        if units.is_empty()
            || units.contains(&0)
            || (operation == Operation::Unicode && units.iter().any(|&ch| ch > 127))
        {
            return Err(123);
        }
        let mut status = 0;
        // Check BiDi and joiner context. Use nontransitional IDNA processing in both directions.
        let converter = Converter(
            unsafe { (api.open)((flags & 2) | 0x3c, &mut status) },
            api.close,
        );
        if status > 0 || converter.0.is_null() {
            return Err(8);
        }
        // Nameprep leaves an ASCII-only name as supplied, including ACE labels.
        let preserve_ascii = operation == Operation::Nameprep
            && units.iter().all(|&unit| (0x20..=0x7e).contains(&unit));
        let convert = if operation == Operation::Ascii || preserve_ascii {
            api.ascii
        } else {
            api.unicode
        };
        let mut mapped = [0u16; 1024];
        let mut info = Info {
            size: std::mem::size_of::<Info>() as i16,
            transitional_difference: 0,
            reserved_byte: 0,
            errors: 0,
            reserved: [0; 2],
        };
        let count = unsafe {
            convert(
                converter.0,
                units.as_ptr(),
                units.len() as i32,
                mapped.as_mut_ptr(),
                mapped.len() as i32,
                &mut info,
                &mut status,
            )
        };
        if status > 0 || count <= 0 || info.errors != 0 {
            return Err(123);
        }
        let result = if preserve_ascii {
            &units[..]
        } else {
            &mapped[..count as usize]
        };
        let required = result.len() as i32 + i32::from(terminated);
        if capacity == 0 {
            return Ok(required);
        }
        if capacity < required {
            return Err(122);
        }
        for (index, unit) in result.iter().copied().enumerate() {
            unsafe { output.add(index).write_unaligned(unit) };
        }
        if terminated {
            unsafe { output.add(result.len()).write_unaligned(0) };
        }
        Ok(required)
    }
}

#[cfg(windows)]
#[link(name = "normaliz")]
unsafe extern "system" {
    #[link_name = "IdnToAscii"]
    fn host_ascii(
        flags: u32,
        source: *const u16,
        count: i32,
        output: *mut u16,
        capacity: i32,
    ) -> i32;
    #[link_name = "IdnToNameprepUnicode"]
    fn host_nameprep(
        flags: u32,
        source: *const u16,
        count: i32,
        output: *mut u16,
        capacity: i32,
    ) -> i32;
    #[link_name = "IdnToUnicode"]
    fn host_unicode(
        flags: u32,
        source: *const u16,
        count: i32,
        output: *mut u16,
        capacity: i32,
    ) -> i32;
}

macro_rules! export_idn {
    ($name:ident, $host:ident, $operation:ident) => {
        pub unsafe extern "win64" fn $name(
            flags: u32,
            source: *const u16,
            count: i32,
            output: *mut u16,
            capacity: i32,
        ) -> i32 {
            #[cfg(windows)]
            return unsafe { $host(flags, source, count, output, capacity) };
            #[cfg(target_os = "linux")]
            return unsafe {
                linux::convert(
                    Operation::$operation,
                    flags,
                    source,
                    count,
                    output,
                    capacity,
                )
            }
            .unwrap_or_else(|error| {
                mead_rt::set_guest_last_error(error);
                0
            });
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (flags, source, count, output, capacity);
                mead_rt::set_guest_last_error(50);
                0
            }
        }
    };
}

export_idn!(IdnToAscii, host_ascii, Ascii);
export_idn!(IdnToUnicode, host_unicode, Unicode);
export_idn!(IdnToNameprepUnicode, host_nameprep, Nameprep);

#[cfg(all(test, target_os = "linux"))]
#[test]
fn idn_conversion_round_trips_and_checks_capacity() {
    let domain: Vec<_> = "bücher.example".encode_utf16().chain([0]).collect();
    let expected: Vec<_> = "xn--bcher-kva.example".encode_utf16().chain([0]).collect();
    let mut ascii = [0u16; 64];
    let mut unicode = [0u16; 64];
    unsafe {
        assert_eq!(
            IdnToAscii(2, domain.as_ptr(), -1, std::ptr::null_mut(), 0),
            expected.len() as i32
        );
        assert_eq!(IdnToAscii(2, domain.as_ptr(), -1, ascii.as_mut_ptr(), 1), 0);
        assert_eq!(mead_rt::guest_last_error(), 122);
        assert_eq!(
            IdnToAscii(2, domain.as_ptr(), -1, ascii.as_mut_ptr(), 64),
            expected.len() as i32
        );
        assert_eq!(&ascii[..expected.len()], expected);
        assert_eq!(
            IdnToUnicode(2, ascii.as_ptr(), -1, unicode.as_mut_ptr(), 64),
            domain.len() as i32
        );
        assert_eq!(&unicode[..domain.len()], domain);
        let unprepared: Vec<_> = "ＢÜCHER。example".encode_utf16().chain([0]).collect();
        assert_eq!(
            IdnToNameprepUnicode(0, unprepared.as_ptr(), -1, unicode.as_mut_ptr(), 64),
            domain.len() as i32
        );
        assert_eq!(&unicode[..domain.len()], domain);
        assert_eq!(
            IdnToNameprepUnicode(2, ascii.as_ptr(), -1, unicode.as_mut_ptr(), 64),
            expected.len() as i32
        );
        assert_eq!(&unicode[..expected.len()], expected);
    }
}
