//! TrueType glyph contours and the DirectWrite geometry sink adapter.
use super::*;

type Point = [f32; 2];

#[derive(Clone, Copy)]
struct Vertex {
    point: Point,
    on_curve: bool,
}

type Contours = Vec<Vec<Vertex>>;

fn byte(data: &mut &[u8]) -> Option<u8> {
    let (value, rest) = data.split_first()?;
    *data = rest;
    Some(*value)
}

fn word(data: &mut &[u8]) -> Option<u16> {
    let (value, rest) = data.split_first_chunk()?;
    *data = rest;
    Some(u16::from_be_bytes(*value))
}

fn coordinates(data: &mut &[u8], flags: &[u8], short: u8, positive: u8) -> Option<Vec<f32>> {
    let mut position = 0i32;
    flags
        .iter()
        .map(|flag| {
            let delta = match (flag & short != 0, flag & positive != 0) {
                (true, true) => i32::from(byte(data)?),
                (true, false) => -i32::from(byte(data)?),
                (false, true) => 0,
                (false, false) => i32::from(word(data)? as i16),
            };
            position += delta;
            Some(position as f32)
        })
        .collect()
}

fn simple(mut data: &[u8], count: usize) -> Option<Contours> {
    if count == 0 {
        return Some(Vec::new());
    }
    let ends: Vec<_> = (0..count)
        .map(|_| word(&mut data).map(usize::from))
        .collect::<Option<_>>()?;
    let instructions = usize::from(word(&mut data)?);
    data = data.get(instructions..)?;
    let vertices = ends.last()? + 1;
    let mut flags = Vec::with_capacity(vertices);
    while flags.len() < vertices {
        let flag = byte(&mut data)?;
        let run = if flag & 8 == 0 {
            1
        } else {
            usize::from(byte(&mut data)?) + 1
        };
        if flags.len() + run > vertices {
            return None;
        }
        flags.resize(flags.len() + run, flag);
    }
    let xs = coordinates(&mut data, &flags, 2, 16)?;
    let ys = coordinates(&mut data, &flags, 4, 32)?;
    let points: Vec<_> = xs
        .into_iter()
        .zip(ys)
        .zip(flags)
        .map(|((x, y), flag)| Vertex {
            point: [x, y],
            on_curve: flag & 1 != 0,
        })
        .collect();
    let mut start = 0;
    ends.into_iter()
        .map(|end| {
            let contour = points.get(start..=end)?;
            if contour.is_empty() {
                return None;
            }
            start = end + 1;
            Some(contour.to_vec())
        })
        .collect()
}

fn contours(font: &[u8], glyph: u16, depth: u8, budget: &mut usize) -> Option<Contours> {
    if depth >= 16 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let record = sfnt::glyph_record(font, glyph)?;
    if record.is_empty() {
        return Some(Vec::new());
    }
    let mut data = record;
    let count = word(&mut data)? as i16;
    data = data.get(8..)?;
    if count >= 0 {
        return simple(data, count as usize);
    }
    let mut result: Contours = Vec::new();
    loop {
        let flags = word(&mut data)?;
        let child = word(&mut data)?;
        let (a, b) = if flags & 1 != 0 {
            (word(&mut data)?, word(&mut data)?)
        } else {
            (u16::from(byte(&mut data)?), u16::from(byte(&mut data)?))
        };
        let fixed = |data: &mut &[u8]| Some(f32::from(word(data)? as i16) / 16384.0);
        let transform = if flags & 8 != 0 {
            let scale = fixed(&mut data)?;
            [scale, 0.0, 0.0, scale]
        } else if flags & 64 != 0 {
            [fixed(&mut data)?, 0.0, 0.0, fixed(&mut data)?]
        } else if flags & 128 != 0 {
            [
                fixed(&mut data)?,
                fixed(&mut data)?,
                fixed(&mut data)?,
                fixed(&mut data)?,
            ]
        } else {
            [1.0, 0.0, 0.0, 1.0]
        };
        let map = |[x, y]: Point| {
            [
                x * transform[0] + y * transform[2],
                x * transform[1] + y * transform[3],
            ]
        };
        let mut component = contours(font, child, depth + 1, budget)?;
        for vertex in component.iter_mut().flatten() {
            vertex.point = map(vertex.point);
        }
        let offset = if flags & 2 != 0 {
            let signed = |value| {
                if flags & 1 != 0 {
                    value as i16
                } else {
                    i16::from(value as i8)
                }
            };
            let offset = [f32::from(signed(a)), f32::from(signed(b))];
            if flags & 0x800 != 0 {
                map(offset)
            } else {
                offset
            }
        } else {
            let from = result.iter().flatten().nth(usize::from(a))?.point;
            let to = component.iter().flatten().nth(usize::from(b))?.point;
            [from[0] - to[0], from[1] - to[1]]
        };
        for vertex in component.iter_mut().flatten() {
            vertex.point[0] += offset[0];
            vertex.point[1] += offset[1];
        }
        result.extend(component);
        if flags & 32 == 0 {
            return Some(result);
        }
    }
}

fn lerp(a: Point, b: Point, t: f32) -> Point {
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]
}

struct Sink {
    object: usize,
    begin: unsafe extern "win64" fn(usize, u64, u32),
    line: unsafe extern "win64" fn(usize, *const Point, u32),
    curve: unsafe extern "win64" fn(usize, *const [Point; 3], u32),
    end: unsafe extern "win64" fn(usize, u32),
}

impl Sink {
    unsafe fn contour(&self, points: &[Vertex], map: impl Fn(Point) -> Point) {
        let (Some(first), Some(last)) = (points.first(), points.last()) else {
            return;
        };
        let (start, remaining) = if first.on_curve {
            (first.point, &points[1..])
        } else if last.on_curve {
            (last.point, &points[..points.len() - 1])
        } else {
            (lerp(last.point, first.point, 0.5), points)
        };
        let start = map(start);
        let packed = u64::from(start[0].to_bits()) | (u64::from(start[1].to_bits()) << 32);
        unsafe { (self.begin)(self.object, packed, 0) };
        let mut position = start;
        let mut control = None;
        for vertex in remaining
            .iter()
            .copied()
            .map(|mut vertex| {
                vertex.point = map(vertex.point);
                vertex
            })
            .chain([Vertex {
                point: start,
                on_curve: true,
            }])
        {
            let end = match (control, vertex.on_curve) {
                (_, true) => vertex.point,
                (Some(previous), false) => lerp(previous, vertex.point, 0.5),
                (None, false) => {
                    control = Some(vertex.point);
                    continue;
                }
            };
            if let Some(control) = control {
                let curve = [
                    lerp(position, control, 2.0 / 3.0),
                    lerp(end, control, 2.0 / 3.0),
                    end,
                ];
                unsafe { (self.curve)(self.object, &curve, 1) };
            } else if position != end {
                unsafe { (self.line)(self.object, &end, 1) };
            }
            position = end;
            control = (!vertex.on_curve).then_some(vertex.point);
        }
        unsafe { (self.end)(self.object, 1) };
    }
}

fn oblique_x(x: f32, y: f32, simulations: u32) -> f32 {
    if simulations & 2 != 0 { x + y / 3.0 } else { x }
}

pub(super) unsafe extern "win64" fn outline(
    this: *mut Object,
    em: f32,
    glyphs: *const u16,
    advances: *const f32,
    offsets: *const Point,
    count: u32,
    sideways: i32,
    rtl: i32,
    sink: usize,
) -> i32 {
    if !em.is_finite() || em <= 0.0 || glyphs.is_null() || sink == 0 {
        return E_INVALIDARG;
    }
    let font = unsafe { face_bytes(&*this) };
    let simulations = unsafe { super::face_simulations(this) };
    if crate::user32::linux_fonts::sfnt_data(font, u32::from_le_bytes(*b"glyf")).is_none() {
        return E_NOTIMPL;
    }
    let Some([units, ..]) = sfnt::metrics(font) else {
        return DWRITE_E_FILEFORMAT;
    };
    if units == 0 {
        return DWRITE_E_FILEFORMAT;
    }
    let scale = em / f32::from(units);
    let table = unsafe { (sink as *const *const *const ()).read() };
    let (set_fill, sink) = unsafe {
        let set_fill: unsafe extern "win64" fn(usize, u32) =
            std::mem::transmute(table.add(3).read());
        (
            set_fill,
            Sink {
                object: sink,
                begin: std::mem::transmute(table.add(5).read()),
                line: std::mem::transmute(table.add(6).read()),
                curve: std::mem::transmute(table.add(7).read()),
                end: std::mem::transmute(table.add(8).read()),
            },
        )
    };
    unsafe { set_fill(sink.object, 1) };
    let direction = if rtl == 0 { 1.0 } else { -1.0 };
    let mut pen = 0.0;
    for index in 0..count as usize {
        let glyph = unsafe { glyphs.add(index).read_unaligned() };
        let Some(contours) = contours(font, glyph, 0, &mut 256) else {
            return DWRITE_E_FILEFORMAT;
        };
        let Some(metrics) = sfnt::design_metrics(font, glyph) else {
            return DWRITE_E_FILEFORMAT;
        };
        let [advance_offset, ascent_offset] = if offsets.is_null() {
            [0.0; 2]
        } else {
            unsafe { offsets.add(index).read_unaligned() }
        };
        let advance = if advances.is_null() {
            metrics[if sideways == 0 { 1 } else { 4 }] as f32 * scale
        } else {
            unsafe { advances.add(index).read_unaligned() }
        };
        let mut origin = pen + advance_offset * direction;
        if rtl != 0 {
            origin -= advance;
        }
        for contour in contours {
            unsafe {
                sink.contour(&contour, |[x, y]| {
                    let x = oblique_x(x, y, simulations);
                    if sideways == 0 {
                        [origin + x * scale, -ascent_offset - y * scale]
                    } else {
                        [
                            origin + (y - metrics[6] as f32) * scale,
                            -ascent_offset + x * scale,
                        ]
                    }
                })
            };
        }
        pen += direction * advance;
    }
    0
}


#[test]
fn oblique_simulation_shears_above_and_below_the_baseline() {
    assert_eq!(oblique_x(10.0, 30.0, 2), 20.0);
    assert_eq!(oblique_x(10.0, -6.0, 2), 8.0);
    assert_eq!(oblique_x(10.0, 30.0, 0), 10.0);
}
