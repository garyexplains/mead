//! SPIR-V translations of the wgpu-generated egui vertex and gamma fragment shaders.
use super::indirect_shader::Module;
use sha2::{Digest, Sha256};

pub(super) const VERTEX: &[u8] = b"Mead SPIR-V shader: egui vertex";
pub(super) const FRAGMENT: &[u8] = b"Mead SPIR-V shader: egui gamma fragment";

const VERTEX_SOURCE: [u8; 32] = [
    0xf1, 0xe8, 0x2e, 0x18, 0x43, 0x90, 0x2c, 0x31, 0x71, 0xdb, 0x76, 0x93, 0x63, 0x54, 0x76, 0xeb,
    0x2d, 0x20, 0x65, 0xde, 0x20, 0x6e, 0xa5, 0x92, 0xe5, 0xff, 0x0b, 0xdc, 0x2c, 0xb9, 0x1b, 0xde,
];
const FRAGMENT_SOURCE: [u8; 32] = [
    0x79, 0x13, 0x1c, 0x67, 0xaf, 0xa9, 0x28, 0xae, 0x29, 0xc7, 0x60, 0x02, 0xc1, 0x6b, 0x57, 0x38,
    0x57, 0x98, 0xb7, 0xda, 0x09, 0xc6, 0x54, 0xc7, 0xe4, 0x2d, 0x4d, 0x6f, 0xf8, 0xa5, 0xb4, 0x85,
];

pub(crate) fn compile(entry: &[u8], profile: &[u8], source: &[u8]) -> Option<&'static [u8]> {
    let (expected, marker) = match (entry, profile) {
        (b"vs_main", b"vs_5_1") => (VERTEX_SOURCE, VERTEX),
        (b"fs_main_gamma_framebuffer", b"ps_5_1") => (FRAGMENT_SOURCE, FRAGMENT),
        _ => return None,
    };
    let digest: [u8; 32] = Sha256::digest(source).into();
    (digest == expected).then_some(marker)
}

const MAIN: u32 = 1;
const VOID: u32 = 2;
const FUNCTION: u32 = 3;
const FLOAT: u32 = 4;
const UINT: u32 = 5;
const VEC2: u32 = 6;
const VEC4: u32 = 7;
const LOCALS: u32 = 8;
const LOCALS_PTR: u32 = 9;
const LOCALS_VAR: u32 = 10;
const UNIFORM_VEC2: u32 = 11;
const UNIFORM_UINT: u32 = 12;
const ZERO_UINT: u32 = 13;
const ONE_UINT: u32 = 14;
const TWO_UINT: u32 = 15;
const ZERO_FLOAT: u32 = 16;
const ONE_FLOAT: u32 = 17;
const TWO_FLOAT: u32 = 18;
const START: u32 = 19;
const GLSL: u32 = 20;
const IN_UV: u32 = 21;
const IN_COLOR: u32 = 22;
const IN_POSITION: u32 = 23;
const OUT_UV: u32 = 24;
const OUT_COLOR: u32 = 25;
const OUT_POSITION: u32 = 26;
const BOOL: u32 = 27;

fn module(fragment: bool, interface: &[u32], next_id: u32) -> Module {
    let mut module = Module {
        words: vec![0x07230203, 0x10000, 0, 0, 0],
        next_id,
    };
    module.emit(17, &[1]); // Shader
    if fragment {
        module.emit(17, &[29]); // SampledImageArrayDynamicIndexing
        module.emit(17, &[50]); // ImageQuery
        module.emit(11, &[GLSL, 0x4c534c47, 0x6474732e, 0x3035342e, 0]);
    }
    module.emit(14, &[0, 1]);
    let mut entry = vec![
        if fragment { 4 } else { 0 },
        MAIN,
        u32::from_le_bytes(*b"main"),
        0,
    ];
    entry.extend_from_slice(interface);
    module.emit(15, &entry);
    if fragment {
        module.emit(16, &[MAIN, 7]); // OriginUpperLeft
    }
    module.emit(71, &[LOCALS, 2]); // Block
    for (member, offset) in [0, 8, 12].into_iter().enumerate() {
        module.emit(72, &[LOCALS, member as u32, 35, offset]);
    }
    module
}

fn binding(module: &mut Module, id: u32, (set, binding): (u32, u32)) {
    module.emit(71, &[id, 34, set]);
    module.emit(71, &[id, 33, binding]);
}

fn types(module: &mut Module) {
    module.emit(19, &[VOID]);
    module.emit(20, &[BOOL]);
    module.emit(21, &[UINT, 32, 0]);
    module.emit(22, &[FLOAT, 32]);
    module.emit(23, &[VEC2, FLOAT, 2]);
    module.emit(23, &[VEC4, FLOAT, 4]);
    module.emit(30, &[LOCALS, VEC2, UINT, UINT]);
    module.emit(32, &[LOCALS_PTR, 2, LOCALS]);
    module.emit(32, &[UNIFORM_VEC2, 2, VEC2]);
    module.emit(32, &[UNIFORM_UINT, 2, UINT]);
    module.emit(33, &[FUNCTION, VOID]);
    for (id, value) in [(ZERO_UINT, 0), (ONE_UINT, 1), (TWO_UINT, 2)] {
        module.emit(43, &[UINT, id, value]);
    }
    for (id, value) in [(ZERO_FLOAT, 0.0f32), (ONE_FLOAT, 1.0), (TWO_FLOAT, 2.0)] {
        module.emit(43, &[FLOAT, id, value.to_bits()]);
    }
    module.emit(59, &[LOCALS_PTR, LOCALS_VAR, 2]);
}

fn finish(mut module: Module) -> Vec<u32> {
    module.emit(253, &[]);
    module.emit(56, &[]);
    module.words[3] = module.next_id;
    module.words
}

pub(super) fn vertex(locals: (u32, u32)) -> Vec<u32> {
    const INPUT_VEC2: u32 = 28;
    const INPUT_UINT: u32 = 29;
    const OUTPUT_VEC2: u32 = 30;
    const OUTPUT_VEC4: u32 = 31;
    const COLOR_MASK: u32 = 32;
    const COLOR_MAX: u32 = 33;
    let mut module = module(
        false,
        &[
            IN_POSITION,
            IN_UV,
            IN_COLOR,
            OUT_UV,
            OUT_COLOR,
            OUT_POSITION,
        ],
        37,
    );
    binding(&mut module, LOCALS_VAR, locals);
    for (id, location) in [
        (IN_POSITION, 0),
        (IN_UV, 1),
        (IN_COLOR, 2),
        (OUT_UV, 0),
        (OUT_COLOR, 1),
    ] {
        module.emit(71, &[id, 30, location]);
    }
    module.emit(71, &[OUT_POSITION, 11, 0]); // Position
    types(&mut module);
    for (id, class, ty) in [
        (INPUT_VEC2, 1, VEC2),
        (INPUT_UINT, 1, UINT),
        (OUTPUT_VEC2, 3, VEC2),
        (OUTPUT_VEC4, 3, VEC4),
    ] {
        module.emit(32, &[id, class, ty]);
    }
    module.emit(43, &[UINT, COLOR_MASK, 255]);
    module.emit(43, &[FLOAT, COLOR_MAX, 255.0f32.to_bits()]);
    for i in 1..4 {
        module.emit(43, &[UINT, COLOR_MAX + i, i * 8]);
    }
    for (ty, id, class) in [
        (INPUT_VEC2, IN_POSITION, 1),
        (INPUT_VEC2, IN_UV, 1),
        (INPUT_UINT, IN_COLOR, 1),
        (OUTPUT_VEC2, OUT_UV, 3),
        (OUTPUT_VEC4, OUT_COLOR, 3),
        (OUTPUT_VEC4, OUT_POSITION, 3),
    ] {
        module.emit(59, &[ty, id, class]);
    }
    module.emit(54, &[VOID, MAIN, 0, FUNCTION]);
    module.emit(248, &[START]);
    let uv = module.result(61, VEC2, &[IN_UV]);
    module.emit(62, &[OUT_UV, uv]);
    let packed = module.result(61, UINT, &[IN_COLOR]);
    let mut rgba = [0; 4];
    for i in 0..4u32 {
        let channel = if i == 0 {
            packed
        } else {
            module.result(194, UINT, &[packed, COLOR_MAX + i])
        };
        let masked = module.result(199, UINT, &[channel, COLOR_MASK]);
        let value = module.result(112, FLOAT, &[masked]);
        rgba[i as usize] = module.result(136, FLOAT, &[value, COLOR_MAX]);
    }
    let color = module.result(80, VEC4, &rgba);
    module.emit(62, &[OUT_COLOR, color]);
    let input = module.result(61, VEC2, &[IN_POSITION]);
    let screen_ptr = module.result(65, UNIFORM_VEC2, &[LOCALS_VAR, ZERO_UINT]);
    let screen = module.result(61, VEC2, &[screen_ptr]);
    let scaled = module.result(142, VEC2, &[input, TWO_FLOAT]);
    let fraction = module.result(136, VEC2, &[scaled, screen]);
    let x = module.result(81, FLOAT, &[fraction, 0]);
    let y = module.result(81, FLOAT, &[fraction, 1]);
    let x = module.result(131, FLOAT, &[x, ONE_FLOAT]);
    let y = module.result(131, FLOAT, &[ONE_FLOAT, y]);
    let position = module.result(80, VEC4, &[x, y, ZERO_FLOAT, ONE_FLOAT]);
    module.emit(62, &[OUT_POSITION, position]);
    finish(module)
}

pub(super) fn fragment(bindings: [(u32, u32); 4]) -> Vec<u32> {
    const INPUT_VEC2: u32 = 28;
    const INPUT_VEC4: u32 = 29;
    const OUTPUT_VEC4: u32 = 30;
    const IMAGE: u32 = 31;
    const IMAGE_PTR: u32 = 32;
    const IMAGE_VAR: u32 = 33;
    const SAMPLER: u32 = 34;
    const SAMPLER_PTR: u32 = 35;
    const SAMPLER_ARRAY: u32 = 36;
    const SAMPLER_ARRAY_PTR: u32 = 37;
    const SAMPLER_VAR: u32 = 38;
    const SAMPLER_COUNT: u32 = 39;
    const SAMPLED_IMAGE: u32 = 40;
    const INDEX_ARRAY: u32 = 41;
    const INDEX_BLOCK: u32 = 42;
    const INDEX_PTR: u32 = 43;
    const INDEX_VAR: u32 = 44;
    const PIXEL: u32 = 45;
    const PIXEL2: u32 = 46;
    const PIXEL_ZERO: u32 = 47;
    const PIXEL_ONE: u32 = 48;
    const PIXEL_X: u32 = 49;
    const PIXEL_Y: u32 = 50;
    const PIXEL_XY: u32 = 51;
    const HALF: u32 = 52;
    const HALF2: u32 = 53;
    const SAMPLE: u32 = 54;
    const FILTER: u32 = 55;
    const SAMPLED: u32 = 56;
    const DITHER_X: u32 = 57;
    const DITHER_Y: u32 = 58;
    const DITHER_MULTIPLIER: u32 = 59;
    const DITHER_STRENGTH: u32 = 60;
    const DITHER_LEVELS: u32 = 61;
    const DITHER: u32 = 62;
    const DONE: u32 = 63;
    let mut module = module(true, &[IN_UV, IN_COLOR, IN_POSITION, OUT_COLOR], 64);
    for (id, location) in [(IN_UV, 0), (IN_COLOR, 1), (OUT_COLOR, 0)] {
        module.emit(71, &[id, 30, location]);
    }
    module.emit(71, &[IN_POSITION, 11, 15]); // FragCoord
    module.emit(71, &[INDEX_ARRAY, 6, 4]); // ArrayStride
    module.emit(71, &[INDEX_BLOCK, 3]); // BufferBlock (SPIR-V 1.0 storage buffer)
    module.emit(72, &[INDEX_BLOCK, 0, 35, 0]); // Member Offset
    module.emit(72, &[INDEX_BLOCK, 0, 24]); // NonWritable
    for (id, register) in [LOCALS_VAR, IMAGE_VAR, INDEX_VAR, SAMPLER_VAR]
        .into_iter()
        .zip(bindings)
    {
        binding(&mut module, id, register);
    }
    types(&mut module);
    module.emit(21, &[PIXEL, 32, 1]);
    module.emit(23, &[PIXEL2, PIXEL, 2]);
    module.emit(25, &[IMAGE, FLOAT, 1, 0, 0, 0, 1, 0]); // sampled 2D image
    module.emit(26, &[SAMPLER]);
    module.emit(27, &[SAMPLED_IMAGE, IMAGE]);
    module.emit(43, &[UINT, SAMPLER_COUNT, 2048]);
    module.emit(28, &[SAMPLER_ARRAY, SAMPLER, SAMPLER_COUNT]);
    module.emit(29, &[INDEX_ARRAY, UINT]);
    module.emit(30, &[INDEX_BLOCK, INDEX_ARRAY]);
    for (id, class, ty) in [
        (INPUT_VEC2, 1, VEC2),
        (INPUT_VEC4, 1, VEC4),
        (OUTPUT_VEC4, 3, VEC4),
        (IMAGE_PTR, 0, IMAGE),
        (SAMPLER_PTR, 0, SAMPLER),
        (SAMPLER_ARRAY_PTR, 0, SAMPLER_ARRAY),
        (INDEX_PTR, 2, INDEX_BLOCK),
    ] {
        module.emit(32, &[id, class, ty]);
    }
    module.emit(43, &[PIXEL, PIXEL_ZERO, 0]);
    module.emit(43, &[PIXEL, PIXEL_ONE, 1]);
    module.emit(44, &[PIXEL2, PIXEL_X, PIXEL_ONE, PIXEL_ZERO]);
    module.emit(44, &[PIXEL2, PIXEL_Y, PIXEL_ZERO, PIXEL_ONE]);
    module.emit(44, &[PIXEL2, PIXEL_XY, PIXEL_ONE, PIXEL_ONE]);
    for (id, value) in [
        (HALF, 0.5f32),
        (DITHER_X, 0.06711056),
        (DITHER_Y, 0.00583715),
        (DITHER_MULTIPLIER, 52.982918),
        (DITHER_STRENGTH, 0.95),
        (DITHER_LEVELS, 255.0),
    ] {
        module.emit(43, &[FLOAT, id, value.to_bits()]);
    }
    module.emit(44, &[VEC2, HALF2, HALF, HALF]);
    for (ty, id, class) in [
        (INPUT_VEC2, IN_UV, 1),
        (INPUT_VEC4, IN_COLOR, 1),
        (INPUT_VEC4, IN_POSITION, 1),
        (OUTPUT_VEC4, OUT_COLOR, 3),
        (IMAGE_PTR, IMAGE_VAR, 0),
        (SAMPLER_ARRAY_PTR, SAMPLER_VAR, 0),
        (INDEX_PTR, INDEX_VAR, 2),
    ] {
        module.emit(59, &[ty, id, class]);
    }

    module.emit(54, &[VOID, MAIN, 0, FUNCTION]);
    module.emit(248, &[START]);
    let uv = module.result(61, VEC2, &[IN_UV]);
    let color = module.result(61, VEC4, &[IN_COLOR]);
    let image = module.result(61, IMAGE, &[IMAGE_VAR]);
    let filtering = module.result(65, UNIFORM_UINT, &[LOCALS_VAR, TWO_UINT]);
    let filtering = module.result(61, UINT, &[filtering]);
    let hardware_filtering = module.result(170, BOOL, &[filtering, ZERO_UINT]);
    module.emit(247, &[SAMPLED, 0]);
    module.emit(250, &[hardware_filtering, SAMPLE, FILTER]);

    module.emit(248, &[SAMPLE]);
    let index = module.result(65, UNIFORM_UINT, &[INDEX_VAR, ZERO_UINT, ZERO_UINT]);
    let index = module.result(61, UINT, &[index]);
    let sampler = module.result(65, SAMPLER_PTR, &[SAMPLER_VAR, index]);
    let sampler = module.result(61, SAMPLER, &[sampler]);
    let sampled_image = module.result(86, SAMPLED_IMAGE, &[image, sampler]);
    let sampled = module.result(87, VEC4, &[sampled_image, uv]);
    module.emit(249, &[SAMPLED]);

    module.emit(248, &[FILTER]);
    let dimensions = module.result(103, PIXEL2, &[image, PIXEL_ZERO]);
    let dimensions_float = module.result(111, VEC2, &[dimensions]);
    let scaled = module.result(133, VEC2, &[uv, dimensions_float]);
    let pixel = module.result(131, VEC2, &[scaled, HALF2]);
    let fraction = module.result(12, VEC2, &[GLSL, 10, pixel]);
    let pixel_floor = module.result(12, VEC2, &[GLSL, 8, pixel]);
    let pixel_floor = module.result(110, PIXEL2, &[pixel_floor]);
    let max = module.result(130, PIXEL2, &[dimensions, PIXEL_XY]);
    let min = module.result(80, PIXEL2, &[PIXEL_ZERO, PIXEL_ZERO]);
    let mut colors = [0; 4];
    for (i, offset) in [None, Some(PIXEL_X), Some(PIXEL_Y), Some(PIXEL_XY)]
        .into_iter()
        .enumerate()
    {
        let coord = offset.map_or(pixel_floor, |offset| {
            module.result(128, PIXEL2, &[pixel_floor, offset])
        });
        let coord = module.result(12, PIXEL2, &[GLSL, 45, coord, min, max]);
        colors[i] = module.result(95, VEC4, &[image, coord, 2, PIXEL_ZERO]);
    }
    let x = module.result(81, FLOAT, &[fraction, 0]);
    let y = module.result(81, FLOAT, &[fraction, 1]);
    let x = module.result(80, VEC4, &[x; 4]);
    let y = module.result(80, VEC4, &[y; 4]);
    let top = module.result(12, VEC4, &[GLSL, 46, colors[0], colors[1], x]);
    let bottom = module.result(12, VEC4, &[GLSL, 46, colors[2], colors[3], x]);
    let filtered = module.result(12, VEC4, &[GLSL, 46, top, bottom, y]);
    module.emit(249, &[SAMPLED]);

    module.emit(248, &[SAMPLED]);
    let sample = module.result(245, VEC4, &[sampled, SAMPLE, filtered, FILTER]);
    let color = module.result(133, VEC4, &[color, sample]);
    let dithering = module.result(65, UNIFORM_UINT, &[LOCALS_VAR, ONE_UINT]);
    let dithering = module.result(61, UINT, &[dithering]);
    let dithering = module.result(170, BOOL, &[dithering, ONE_UINT]);
    module.emit(247, &[DONE, 0]);
    module.emit(250, &[dithering, DITHER, DONE]);

    module.emit(248, &[DITHER]);
    let position = module.result(61, VEC4, &[IN_POSITION]);
    let x = module.result(81, FLOAT, &[position, 0]);
    let y = module.result(81, FLOAT, &[position, 1]);
    let x = module.result(133, FLOAT, &[x, DITHER_X]);
    let y = module.result(133, FLOAT, &[y, DITHER_Y]);
    let noise = module.result(129, FLOAT, &[x, y]);
    let noise = module.result(12, FLOAT, &[GLSL, 10, noise]);
    let noise = module.result(133, FLOAT, &[noise, DITHER_MULTIPLIER]);
    let noise = module.result(12, FLOAT, &[GLSL, 10, noise]);
    let noise = module.result(131, FLOAT, &[noise, HALF]);
    let noise = module.result(133, FLOAT, &[noise, DITHER_STRENGTH]);
    let noise = module.result(136, FLOAT, &[noise, DITHER_LEVELS]);
    let noise = module.result(80, VEC4, &[noise, noise, noise, ZERO_FLOAT]);
    let dithered = module.result(129, VEC4, &[color, noise]);
    module.emit(249, &[DONE]);

    module.emit(248, &[DONE]);
    let result = module.result(245, VEC4, &[color, SAMPLED, dithered, DITHER]);
    module.emit(62, &[OUT_COLOR, result]);
    finish(module)
}
