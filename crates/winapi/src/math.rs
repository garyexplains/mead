//! UCRT scalar math imports used by guests.
//!
//! These use Rust's host-side floating-point operations, but expose the exact
//! Win64 ABI signatures expected by guest CRT imports. In particular, float
//! results remain in `xmm0`; returning integer zero from an import trap changes
//! layout calculations into tight, invalid loops.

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
