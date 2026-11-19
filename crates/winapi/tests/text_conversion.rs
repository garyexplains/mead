use mead_winapi::kernel32::{lstrcpynW, WideCharToMultiByte};

#[test]
fn explicit_utf8_count_does_not_append_a_nul() {
    let input = [0x00e9, 0];
    let mut output = [0xff; 4];
    let convert = |count, output: *mut u8, capacity| unsafe {
        WideCharToMultiByte(
            65001,
            0,
            input.as_ptr(),
            count,
            output,
            capacity,
            std::ptr::null(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(convert(1, std::ptr::null_mut(), 0), 2);
    assert_eq!(convert(1, output.as_mut_ptr(), 2), 2);
    assert_eq!(output, [0xc3, 0xa9, 0xff, 0xff]);
    assert_eq!(convert(-1, output.as_mut_ptr(), 3), 3);
    assert_eq!(output, [0xc3, 0xa9, 0, 0xff]);
}

#[test]
fn bounded_wide_copy_terminates_without_overwriting_the_following_unit() {
    let input = [65, 66, 0];
    let mut output = [0xffff; 3];
    let dst = output.as_mut_ptr();
    assert_eq!(unsafe { lstrcpynW(dst, input.as_ptr(), 2) }, dst);
    assert_eq!(output, [65, 0, 0xffff]);
}
