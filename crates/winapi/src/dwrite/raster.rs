//! Software alpha textures for the DirectWrite glyph run analysis interface.
use super::*;

pub(super) const IID: u128 = guid(
    0x7d97dbf7,
    0xe085,
    0x42d4,
    [0x81, 0xe3, 0x6a, 0x88, 0x3b, 0xde, 0xd1, 0x18],
);
const UNSUPPORTED_OPERATION: i32 = 0x8898_5009u32 as i32;

type Point = [f32; 2];
type Rect = [i32; 4];

#[repr(C)]
pub(super) struct GlyphRun {
    pub(super) face: *mut Object,
    pub(super) em: f32,
    pub(super) count: u32,
    pub(super) glyphs: *const u16,
    pub(super) advances: *const f32,
    pub(super) offsets: *const Point,
    pub(super) sideways: i32,
    pub(super) direction: u32,
}

#[repr(C)]
struct Path {
    vtable: *const *const (),
    contours: Vec<Vec<Point>>,
}

impl Path {
    fn new() -> Self {
        Self {
            vtable: PATH_VTABLE.0.as_ptr(),
            contours: Vec::new(),
        }
    }
}

unsafe extern "win64" fn no_op(_this: *mut Path, _value: u32) {}

unsafe extern "win64" fn begin(this: *mut Path, packed: u64, _kind: u32) {
    let point = [
        f32::from_bits(packed as u32),
        f32::from_bits((packed >> 32) as u32),
    ];
    unsafe { (*this).contours.push(vec![point]) };
}

unsafe extern "win64" fn lines(this: *mut Path, points: *const Point, count: u32) {
    if let Some(contour) = unsafe { (*this).contours.last_mut() } {
        contour.extend_from_slice(unsafe { std::slice::from_raw_parts(points, count as usize) });
    }
}

unsafe extern "win64" fn curves(this: *mut Path, points: *const [Point; 3], count: u32) {
    if let Some(contour) = unsafe { (*this).contours.last_mut() } {
        let segments = unsafe { std::slice::from_raw_parts(points, count as usize) };
        for [one, two, end] in segments {
            let start = *contour.last().unwrap();
            for step in 1..=12 {
                let t = step as f32 / 12.0;
                let one_minus = 1.0 - t;
                let keys = [
                    one_minus.powi(3),
                    3.0 * t * one_minus.powi(2),
                    3.0 * t.powi(2) * one_minus,
                    t.powi(3),
                ];
                let axis =
                    |i| start[i] * keys[0] + one[i] * keys[1] + two[i] * keys[2] + end[i] * keys[3];
                contour.push([axis(0), axis(1)]);
            }
        }
    }
}

static PATH_VTABLE: Vtable<9> = Vtable([
    ptr::null(),
    ptr::null(),
    ptr::null(),
    no_op as *const (),
    no_op as *const (),
    begin as *const (),
    lines as *const (),
    curves as *const (),
    no_op as *const (),
]);

pub(super) struct Analysis {
    mode: u32,
    bounds: Rect,
    edges: Vec<(Point, Point)>,
}

impl Analysis {
    fn texture_kind(&self) -> u32 {
        u32::from(self.mode != 1)
    }

    fn fill(&self, rect: Rect, output: &mut [u8]) {
        let [left, top, right, bottom] = rect;
        let channels = if self.texture_kind() == 0 { 1 } else { 3 };
        let steps = if channels == 1 { 1 } else { 4 };
        let width = (right - left) as usize;
        let pitch = width * channels;
        let start = left.max(self.bounds[0]);
        let end = right.min(self.bounds[2]);
        if start >= end {
            return;
        }
        let mut crossings = Vec::new();
        let mut coverage = vec![0u8; (end - start) as usize * channels];
        let h_samples = (channels * steps) as f32;
        for y in top.max(self.bounds[1])..bottom.min(self.bounds[3]) {
            coverage.fill(0);
            for sub_y in 0..steps {
                let sample_y = y as f32 + (sub_y as f32 + 0.5) / steps as f32;
                crossings.clear();
                for (a, b) in &self.edges {
                    if a[1].min(b[1]) <= sample_y && sample_y < a[1].max(b[1]) {
                        let x = a[0] + (b[0] - a[0]) * ((sample_y - a[1]) / (b[1] - a[1]));
                        crossings.push((x, if a[1] < b[1] { 1 } else { -1 }));
                    }
                }
                crossings.sort_unstable_by(|(a, _), (b, _)| a.total_cmp(b));
                let mut winding = 0;
                let mut previous = 0.0;
                for &(x, delta) in &crossings {
                    if winding != 0 {
                        let first = (((previous - start as f32) * h_samples - 0.5).ceil() as usize)
                            .min(coverage.len() * steps);
                        let limit = (((x - start as f32) * h_samples - 0.5).ceil() as usize)
                            .min(coverage.len() * steps);
                        for pixel in first..limit {
                            coverage[pixel / steps] += 1;
                        }
                    }
                    winding += delta;
                    previous = x;
                }
            }
            let offset = (y - top) as usize * pitch + (start - left) as usize * channels;
            for (dst, &samples) in output[offset..offset + coverage.len()]
                .iter_mut()
                .zip(&coverage)
            {
                *dst = (usize::from(samples) * 255 / (steps * steps)) as u8;
            }
        }
    }
}

pub(super) unsafe extern "win64" fn glyph_analysis(
    _this: *mut Object,
    run: *const GlyphRun,
    pixels_per_dip: f32,
    transform: *const [f32; 6],
    mode: u32,
    measuring: u32,
    x: f32,
    y: f32,
    out: *mut *mut Object,
) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe { out.write_unaligned(ptr::null_mut()) };
    if run.is_null()
        || !pixels_per_dip.is_finite()
        || pixels_per_dip <= 0.0
        || !(1..=5).contains(&mode)
        || measuring > 2
    {
        return E_INVALIDARG;
    }
    let run = unsafe { run.read_unaligned() };
    if run.face.is_null() || unsafe { (*run.face).vtable } != FACE_VTABLE.0.as_ptr() {
        return E_INVALIDARG;
    }
    let mut path = Path::new();
    if run.count != 0 {
        let result = unsafe {
            outline(
                run.face,
                run.em,
                run.glyphs,
                run.advances,
                run.offsets,
                run.count,
                run.sideways,
                (run.direction & 1) as i32,
                &mut path as *mut Path as usize,
            )
        };
        if result < 0 {
            return result;
        }
    }
    let matrix = if transform.is_null() {
        [1.0, 0.0, 0.0, 1.0, 0.0, 0.0]
    } else {
        unsafe { transform.read_unaligned() }
    };
    let mut minima = [f32::INFINITY; 2];
    let mut maxima = [f32::NEG_INFINITY; 2];
    let mut edges = Vec::new();
    for mut contour in path.contours {
        for point in &mut contour {
            let px = point[0] + x;
            let py = point[1] + y;
            *point = [
                (px * matrix[0] + py * matrix[2] + matrix[4]) * pixels_per_dip,
                (px * matrix[1] + py * matrix[3] + matrix[5]) * pixels_per_dip,
            ];
            if !point
                .iter()
                .all(|coordinate| coordinate.is_finite() && coordinate.abs() < 16_000_000.0)
            {
                return E_INVALIDARG;
            }
            for axis in 0..2 {
                minima[axis] = minima[axis].min(point[axis]);
                maxima[axis] = maxima[axis].max(point[axis]);
            }
        }
        let Some(&last) = contour.last() else {
            continue;
        };
        edges.extend(
            std::iter::once(last)
                .chain(contour.iter().copied())
                .zip(contour.iter().copied())
                .filter(|(a, b)| a[1] != b[1]),
        );
    }
    let bounds = if edges.is_empty() {
        [0; 4]
    } else {
        [
            minima[0].floor() as i32,
            minima[1].floor() as i32,
            maxima[0].ceil() as i32,
            maxima[1].ceil() as i32,
        ]
    };
    unsafe {
        create(
            out,
            Payload::GlyphAnalysis(Analysis {
                mode,
                bounds,
                edges,
            }),
        )
    }
}

unsafe fn analysis<'a>(this: *mut Object) -> &'a Analysis {
    let Payload::GlyphAnalysis(analysis) = (unsafe { &(*this).payload }) else {
        unreachable!()
    };
    analysis
}

pub(super) unsafe extern "win64" fn alpha_bounds(this: *mut Object, kind: u32, out: *mut Rect) -> i32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let analysis = unsafe { analysis(this) };
    let bounds = if kind == analysis.texture_kind() {
        analysis.bounds
    } else {
        [0; 4]
    };
    unsafe { out.write_unaligned(bounds) };
    if kind > 1 {
        E_INVALIDARG
    } else {
        0
    }
}

pub(super) unsafe extern "win64" fn alpha_texture(
    this: *mut Object,
    kind: u32,
    bounds: *const Rect,
    out: *mut u8,
    length: u32,
) -> i32 {
    if kind > 1 || bounds.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let analysis = unsafe { analysis(this) };
    if kind != analysis.texture_kind() {
        return UNSUPPORTED_OPERATION;
    }
    let rect @ [left, top, right, bottom] = unsafe { bounds.read_unaligned() };
    let (Some(width), Some(height)) = (right.checked_sub(left), bottom.checked_sub(top)) else {
        return E_INVALIDARG;
    };
    if width < 0 || height < 0 {
        return E_INVALIDARG;
    }
    let channels = if kind == 0 { 1 } else { 3 };
    let required = i64::from(width) * i64::from(height);
    if required > i64::from(length / channels) {
        return E_INSUFFICIENT_BUFFER;
    }
    let output = unsafe { std::slice::from_raw_parts_mut(out, length as usize) };
    output.fill(0);
    if required != 0 {
        analysis.fill(rect, output);
    }
    0
}

unsafe extern "win64" fn alpha_blend(
    this: *mut Object,
    params: usize,
    gamma: *mut f32,
    contrast: *mut f32,
    level: *mut f32,
) -> i32 {
    if params == 0 || gamma.is_null() || contrast.is_null() || level.is_null() {
        return E_INVALIDARG;
    }
    let table = unsafe { (params as *const *const *const ()).read() };
    let get = |slot| unsafe {
        let function: unsafe extern "win64" fn(usize) -> f32 =
            std::mem::transmute(table.add(slot).read());
        function(params)
    };
    let is_gdi = matches!(unsafe { analysis(this) }.mode, 2 | 3);
    unsafe {
        gamma.write_unaligned(if is_gdi { 1.4 } else { get(3) });
        contrast.write_unaligned(if is_gdi { 0.0 } else { get(4) });
        level.write_unaligned(if is_gdi { 1.0 } else { get(5) });
    }
    0
}

vtable!(pub(super) VTABLE, 6; alpha_bounds, alpha_texture, alpha_blend);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_texture_clips_to_the_requested_area() {
        let a = [0.0, 0.0];
        let b = [2.0, 0.0];
        let c = [2.0, 2.0];
        let d = [0.0, 2.0];
        let analysis = Analysis {
            mode: 4,
            bounds: [0, 0, 2, 2],
            edges: vec![(a, b), (b, c), (c, d), (d, a)],
        };
        let mut pixels = [0; 18];
        analysis.fill([-1, 1, 2, 3], &mut pixels);
        assert_eq!(&pixels[..9], &[0, 0, 0, 255, 255, 255, 255, 255, 255]);
        assert_eq!(&pixels[9..], &[0; 9]);
    }
}
