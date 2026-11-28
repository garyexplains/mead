//! UCRT scalar math imports used by guests.
//!
//! These use Rust's host-side floating-point operations, but expose the exact
//! Win64 ABI signatures expected by guest CRT imports. In particular, float
//! results remain in `xmm0`; returning integer zero from an import trap changes
//! layout calculations into tight, invalid loops.

pub extern "win64" fn sqrt(value: f64) -> f64 {
    if value < 0.0 {
        unsafe { (crate::msvcrt::_errno() as *mut i32).write(33) }; // EDOM
    }
    value.sqrt()
}

pub extern "win64" fn sqrtf(value: f32) -> f32 {
    if value < 0.0 {
        unsafe { (crate::msvcrt::_errno() as *mut i32).write(33) };
    }
    value.sqrt()
}

pub extern "win64" fn copysign(value: f64, sign: f64) -> f64 {
    value.copysign(sign)
}

pub extern "win64" fn copysignf(value: f32, sign: f32) -> f32 {
    value.copysign(sign)
}

pub extern "win64" fn _dsign(value: f64) -> i32 {
    ((value.to_bits() >> 48) & 0x8000) as i32
}

pub extern "win64" fn _fdsign(value: f32) -> i32 {
    ((value.to_bits() >> 16) & 0x8000) as i32
}

pub unsafe extern "win64" fn modf(value: f64, integer: *mut f64) -> f64 {
    let integral = value.trunc();
    unsafe { integer.write_unaligned(integral) };
    if value.is_nan() {
        value
    } else if value.is_infinite() {
        0.0f64.copysign(value)
    } else {
        (value - integral).copysign(value)
    }
}

pub unsafe extern "win64" fn modff(value: f32, integer: *mut f32) -> f32 {
    let integral = value.trunc();
    unsafe { integer.write_unaligned(integral) };
    if value.is_nan() {
        value
    } else if value.is_infinite() {
        0.0f32.copysign(value)
    } else {
        (value - integral).copysign(value)
    }
}

pub extern "win64" fn acos(value: f64) -> f64 {
    value.acos()
}

pub extern "win64" fn acosf(value: f32) -> f32 {
    value.acos()
}

pub extern "win64" fn acosh(value: f64) -> f64 {
    value.acosh()
}

pub extern "win64" fn acoshf(value: f32) -> f32 {
    value.acosh()
}

pub extern "win64" fn asin(value: f64) -> f64 {
    value.asin()
}

pub extern "win64" fn asinf(value: f32) -> f32 {
    value.asin()
}

pub extern "win64" fn asinh(value: f64) -> f64 {
    value.asinh()
}

pub extern "win64" fn asinhf(value: f32) -> f32 {
    value.asinh()
}

pub extern "win64" fn atan(value: f64) -> f64 {
    value.atan()
}

pub extern "win64" fn atan2(y: f64, x: f64) -> f64 {
    y.atan2(x)
}

pub extern "win64" fn atan2f(y: f32, x: f32) -> f32 {
    y.atan2(x)
}

pub extern "win64" fn atanf(value: f32) -> f32 {
    value.atan()
}

pub extern "win64" fn cbrt(value: f64) -> f64 {
    value.cbrt()
}

pub extern "win64" fn cbrtf(value: f32) -> f32 {
    value.cbrt()
}

pub extern "win64" fn ceil(value: f64) -> f64 {
    value.ceil()
}

pub extern "win64" fn ceilf(value: f32) -> f32 {
    value.ceil()
}

pub extern "win64" fn cos(value: f64) -> f64 {
    value.cos()
}

pub extern "win64" fn cosf(value: f32) -> f32 {
    value.cos()
}

pub extern "win64" fn cosh(value: f64) -> f64 {
    value.cosh()
}

pub extern "win64" fn coshf(value: f32) -> f32 {
    value.cosh()
}

pub extern "win64" fn exp(value: f64) -> f64 {
    value.exp()
}

pub extern "win64" fn exp2(value: f64) -> f64 {
    value.exp2()
}

pub extern "win64" fn exp2f(value: f32) -> f32 {
    value.exp2()
}

pub extern "win64" fn expf(value: f32) -> f32 {
    value.exp()
}

pub extern "win64" fn floor(value: f64) -> f64 {
    value.floor()
}

pub extern "win64" fn floorf(value: f32) -> f32 {
    value.floor()
}

pub extern "win64" fn fma(a: f64, b: f64, c: f64) -> f64 {
    a.mul_add(b, c)
}

pub extern "win64" fn fmaf(a: f32, b: f32, c: f32) -> f32 {
    a.mul_add(b, c)
}

pub extern "win64" fn fmod(x: f64, y: f64) -> f64 {
    x % y
}

pub extern "win64" fn fmodf(x: f32, y: f32) -> f32 {
    x % y
}

pub extern "win64" fn hypotf(x: f32, y: f32) -> f32 {
    x.hypot(y)
}

pub extern "win64" fn log(value: f64) -> f64 {
    value.ln()
}

pub extern "win64" fn log10(value: f64) -> f64 {
    value.log10()
}

pub extern "win64" fn log1p(value: f64) -> f64 {
    value.ln_1p()
}

pub extern "win64" fn log1pf(value: f32) -> f32 {
    value.ln_1p()
}

pub extern "win64" fn log2(value: f64) -> f64 {
    value.log2()
}

pub extern "win64" fn log2f(value: f32) -> f32 {
    value.log2()
}

pub extern "win64" fn logf(value: f32) -> f32 {
    value.ln()
}

pub extern "win64" fn pow(x: f64, y: f64) -> f64 {
    x.powf(y)
}

pub extern "win64" fn powf(x: f32, y: f32) -> f32 {
    x.powf(y)
}

pub extern "win64" fn round(value: f64) -> f64 {
    value.round()
}

pub extern "win64" fn roundf(value: f32) -> f32 {
    value.round()
}

pub extern "win64" fn sin(value: f64) -> f64 {
    value.sin()
}

pub extern "win64" fn sinf(value: f32) -> f32 {
    value.sin()
}

pub extern "win64" fn sinh(value: f64) -> f64 {
    value.sinh()
}

pub extern "win64" fn sinhf(value: f32) -> f32 {
    value.sinh()
}

pub extern "win64" fn tan(value: f64) -> f64 {
    value.tan()
}

pub extern "win64" fn tanf(value: f32) -> f32 {
    value.tan()
}

pub extern "win64" fn tanh(value: f64) -> f64 {
    value.tanh()
}

pub extern "win64" fn tanhf(value: f32) -> f32 {
    value.tanh()
}

pub extern "win64" fn trunc(value: f64) -> f64 {
    value.trunc()
}

pub extern "win64" fn truncf(value: f32) -> f32 {
    value.trunc()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_math_matches_expected_values() {
        assert_eq!(exp2f(3.0), 8.0);
        assert_eq!(ceilf(1.25), 2.0);
        assert_eq!(floorf(-1.25), -2.0);
        assert_eq!(fmodf(-5.5, 2.0), -1.5);
        assert_eq!(fmaf(2.0, 3.0, 4.0), 10.0);
        assert_eq!(round(2.5), 3.0);
        assert!((atan2(1.0, 0.0) - std::f64::consts::FRAC_PI_2).abs() < 1e-12);
    }
}

pub extern "win64" fn hypot(x: f64, y: f64) -> f64 {
    x.hypot(y)
}

/// Win64 long has 32 bits.
pub extern "win64" fn lroundf(value: f32) -> i32 {
    let rounded = f64::from(value).round();
    if (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded) {
        rounded as i32
    } else {
        i32::MIN
    }
}

#[test]
fn fraction_and_sign_follow_crt_special_value_rules() {
    let mut integer = 0.0;
    let fraction = unsafe { modf(f64::NEG_INFINITY, &mut integer) };
    assert_eq!(integer, f64::NEG_INFINITY);
    assert_eq!(fraction.to_bits(), (-0.0f64).to_bits());
    assert_eq!(_dsign(fraction), 0x8000);
    let mut integer = 0.0;
    assert_eq!(unsafe { modff(-2.25, &mut integer) }, -0.25);
    assert_eq!(integer, -2.0);
    assert_eq!(_fdsign(copysignf(f32::NAN, -1.0)), 0x8000);
}

#[cfg(target_os = "linux")]
mod scalar {
    // These libm operations preserve the calling thread's floating-point rounding
    // mode. Translate errno separately from the host's runtime state.
    macro_rules! forward_math {
        ($name:ident, $result:ty, $($arg:ident : $kind:ty),+) => {
            pub unsafe extern "win64" fn $name($($arg: $kind),+) -> $result {
                #[link(name = "m")]
                unsafe extern "C" {
                    #[link_name = stringify!($name)]
                    fn host_call($($arg: $kind),+) -> $result;
                }
                unsafe { with_errno(|| host_call($($arg),+)) }
            }
        };
    }

    unsafe fn with_errno<T>(call: impl FnOnce() -> T) -> T {
        unsafe extern "C" {
            fn __errno_location() -> *mut i32;
        }
        let errno = unsafe { __errno_location() };
        let previous = unsafe { errno.replace(0) };
        let result = call();
        let error = unsafe { errno.replace(previous) };
        if error != 0 {
            unsafe { (crate::msvcrt::_errno() as *mut i32).write(error) };
        }
        result
    }

    forward_math!(atanh, f64, value: f64);
    forward_math!(expm1, f64, value: f64);
    forward_math!(fabs, f64, value: f64);
    forward_math!(fmax, f64, left: f64, right: f64);
    forward_math!(fmaxf, f32, left: f32, right: f32);
    forward_math!(fmin, f64, left: f64, right: f64);
    forward_math!(fminf, f32, left: f32, right: f32);
    forward_math!(frexp, f64, value: f64, exponent: *mut i32);
    forward_math!(scalbn, f64, value: f64, exponent: i32);
    forward_math!(j0, f64, value: f64);
    forward_math!(j1, f64, value: f64);
    forward_math!(jn, f64, order: i32, value: f64);
    forward_math!(y0, f64, value: f64);
    forward_math!(y1, f64, value: f64);
    forward_math!(yn, f64, order: i32, value: f64);
    forward_math!(ldexp, f64, value: f64, exponent: i32);
    forward_math!(llrintf, i64, value: f32);
    forward_math!(llrint, i64, value: f64);
    forward_math!(llround, i64, value: f64);
    forward_math!(llroundf, i64, value: f32);
    forward_math!(log10f, f32, value: f32);
    forward_math!(nearbyint, f64, value: f64);
    forward_math!(nextafter, f64, from: f64, toward: f64);
    forward_math!(nextafterf, f32, from: f32, toward: f32);
    forward_math!(remainder, f64, value: f64, divisor: f64);
    forward_math!(rint, f64, value: f64);
    forward_math!(rintf, f32, value: f32);

    fn guest_long(value: i64) -> i32 {
        // Windows long stays 32-bit in PE32+.
        i32::try_from(value).unwrap_or(i32::MIN)
    }

    pub unsafe extern "win64" fn lrint(value: f64) -> i32 {
        guest_long(unsafe { llrint(value) })
    }

    pub unsafe extern "win64" fn lrintf(value: f32) -> i32 {
        let rounded = unsafe { rintf(value) };
        guest_long(if rounded.is_nan() { i64::MIN } else { rounded as i64 })
    }

    pub unsafe extern "win64" fn lround(value: f64) -> i32 {
        guest_long(unsafe { llround(value) })
    }
}

#[cfg(target_os = "linux")]
pub use scalar::*;

#[cfg(all(test, target_os = "linux"))]
#[test]
fn scalar_exports_preserve_pe_long_width_and_float_results() {
    let mut exponent = 0;
    assert_eq!(unsafe { frexp(-12.0, &mut exponent) }, -0.75);
    assert_eq!(exponent, 4);
    assert_eq!(unsafe { ldexp(-0.75, exponent) }, -12.0);
    assert_eq!(unsafe { nextafterf(1.0, 2.0) }.to_bits(), 1.0f32.to_bits() + 1);
    assert_eq!(unsafe { lround(2_147_483_648.0) }, i32::MIN);
    assert_eq!(unsafe { lround(-2.5) }, -3);
    assert_eq!(unsafe { fmax(f64::NAN, 4.0) }, 4.0);
    assert_eq!(unsafe { fmin(-3.0, f64::NAN) }, -3.0);
    assert_eq!(unsafe { scalbn(-0.75, 4) }, -12.0);
    assert_eq!(unsafe { llrintf(3.0) }, 3);
}
