//! Translations for wgpu's indirect dispatch and draw validation shaders.
//! The recognized HLSL is fixed; any other source goes through the usual compiler path.
use sha2::{Digest, Sha256};

const SOURCE: [u8; 32] = [
    0x1d, 0x28, 0x75, 0x4b, 0xf4, 0x66, 0xa6, 0x0b, 0x6e, 0x1c, 0xcb, 0x38, 0xc8, 0xcd, 0x2a, 0xcc,
    0xfb, 0xb1, 0xeb, 0x2a, 0xfb, 0xb2, 0xc0, 0x2a, 0xec, 0x66, 0x8a, 0x18, 0xb7, 0x3b, 0x64, 0xb0,
];
pub(super) const MARKER: &[u8] =
    b"Mead private compute bytecode: wgpu dispatch-indirect validator v1";

const DRAW_SOURCE: [u8; 32] = [
    0x8c, 0xf0, 0x9c, 0xe9, 0x74, 0x7f, 0x55, 0xf0, 0xb, 0x22, 0xf7, 0x5a, 0xc4, 0xfd, 0x5b, 0xa4,
    0x45, 0x9e, 0x45, 0x3b, 0x77, 0x23, 0xf4, 0x33, 0x52, 0xa5, 0xf5, 0xe9, 0x58, 0x23, 0x99, 0x12,
];
pub(super) const DRAW_MARKER: &[u8] =
    b"Mead private compute bytecode: wgpu draw-indirect validator v1";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Validator {
    Dispatch,
    Draw,
}

pub(crate) fn compile(source: &[u8]) -> Option<Vec<u8>> {
    let digest: [u8; 32] = Sha256::digest(source).into();
    match digest {
        SOURCE => Some(MARKER.to_vec()),
        DRAW_SOURCE => Some(DRAW_MARKER.to_vec()),
        _ => None,
    }
}

pub(super) fn recognized(bytes: &[u8]) -> Option<Validator> {
    match bytes {
        MARKER => Some(Validator::Dispatch),
        DRAW_MARKER => Some(Validator::Draw),
        _ => None,
    }
}

pub(super) struct Module {
    pub(super) words: Vec<u32>,
    pub(super) next_id: u32,
}

impl Module {
    pub(super) fn emit(&mut self, opcode: u32, operands: &[u32]) {
        self.words
            .push(((operands.len() as u32 + 1) << 16) | opcode);
        self.words.extend_from_slice(operands);
    }

    pub(super) fn result(&mut self, opcode: u32, ty: u32, operands: &[u32]) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.words
            .push(((operands.len() as u32 + 3) << 16) | opcode);
        self.words.extend([ty, id]);
        self.words.extend_from_slice(operands);
        id
    }
}

pub(super) fn spirv(src: (u32, u32), dst: (u32, u32), offsets: [u32; 2]) -> Vec<u32> {
    // IDs for declarations before the function. SPIR-V 1.0 uses Uniform /
    // BufferBlock for storage buffers.
    let mut m = Module {
        words: vec![0x07230203, 0x00010000, 0, 0, 0],
        next_id: 25,
    };
    const VOID: u32 = 1;
    const BOOL: u32 = 2;
    const UINT: u32 = 3;
    const FUNCTION: u32 = 4;
    const ARRAY: u32 = 5;
    const BUFFER: u32 = 6;
    const BUFFER_PTR: u32 = 7;
    const BUFFER_UINT: u32 = 8;
    const PUSH_BLOCK: u32 = 9;
    const PUSH_PTR: u32 = 10;
    const PUSH_UINT: u32 = 11;
    const SOURCE_BUFFER: u32 = 12;
    const DEST_BUFFER: u32 = 13;
    const PUSH: u32 = 14;
    const MAIN: u32 = 15;
    const ZERO: u32 = 16;
    const FOUR: u32 = 20;
    const LIMIT: u32 = 22;

    m.emit(17, &[1]); // Shader
    m.emit(14, &[0, 1]); // Logical, GLSL450
    m.emit(15, &[5, MAIN, u32::from_le_bytes(*b"main"), 0]); // GLCompute
    m.emit(16, &[MAIN, 17, 1, 1, 1]); // LocalSize
    m.emit(71, &[ARRAY, 6, 4]); // ArrayStride
    m.emit(71, &[BUFFER, 3]); // BufferBlock
    m.emit(72, &[BUFFER, 0, 35, 0]); // Offset
    m.emit(71, &[PUSH_BLOCK, 2]); // Block
    for (member, offset) in offsets.into_iter().enumerate() {
        m.emit(72, &[PUSH_BLOCK, member as u32, 35, offset]);
    }
    for (variable, (set, binding)) in [(SOURCE_BUFFER, src), (DEST_BUFFER, dst)] {
        m.emit(71, &[variable, 34, set]);
        m.emit(71, &[variable, 33, binding]);
    }
    m.emit(19, &[VOID]);
    m.emit(20, &[BOOL]);
    m.emit(21, &[UINT, 32, 0]);
    m.emit(33, &[FUNCTION, VOID]);
    m.emit(29, &[ARRAY, UINT]);
    m.emit(30, &[BUFFER, ARRAY]);
    m.emit(32, &[BUFFER_PTR, 2, BUFFER]);
    m.emit(32, &[BUFFER_UINT, 2, UINT]);
    m.emit(30, &[PUSH_BLOCK, UINT, UINT]);
    m.emit(32, &[PUSH_PTR, 9, PUSH_BLOCK]);
    m.emit(32, &[PUSH_UINT, 9, UINT]);
    for value in 0..6 {
        m.emit(43, &[UINT, ZERO + value, value]);
    }
    m.emit(43, &[UINT, LIMIT, 65535]);
    m.emit(59, &[BUFFER_PTR, SOURCE_BUFFER, 2]);
    m.emit(59, &[BUFFER_PTR, DEST_BUFFER, 2]);
    m.emit(59, &[PUSH_PTR, PUSH, 9]);
    m.emit(54, &[VOID, MAIN, 0, FUNCTION]);
    m.emit(248, &[23]);

    let index_ptr = m.result(65, PUSH_UINT, &[PUSH, ZERO]);
    let extra_ptr = m.result(65, PUSH_UINT, &[PUSH, ZERO + 1]);
    let index = m.result(61, UINT, &[index_ptr]);
    let extra = m.result(61, UINT, &[extra_ptr]);
    let mut values = [0; 3];
    let mut invalid = [0; 3];
    for i in 0..3u32 {
        let element = m.result(128, UINT, &[index, ZERO + i]);
        let byte = m.result(132, UINT, &[element, FOUR]);
        let byte = m.result(128, UINT, &[byte, extra]);
        let element = m.result(134, UINT, &[byte, FOUR]);
        let address = m.result(65, BUFFER_UINT, &[SOURCE_BUFFER, ZERO, element]);
        let value = m.result(61, UINT, &[address]);
        values[i as usize] = value;
        invalid[i as usize] = m.result(172, BOOL, &[value, LIMIT]);
    }
    let bad = m.result(166, BOOL, &[invalid[0], invalid[1]]);
    let bad = m.result(166, BOOL, &[bad, invalid[2]]);
    for i in 0..6u32 {
        let address = m.result(65, BUFFER_UINT, &[DEST_BUFFER, ZERO, ZERO + i]);
        let result = m.result(169, UINT, &[bad, ZERO, values[(i % 3) as usize]]);
        m.emit(62, &[address, result]);
    }
    m.emit(253, &[]);
    m.emit(56, &[]);
    m.words[3] = m.next_id;
    m.words
}

pub(super) fn draw_spirv(bindings: [(u32, u32); 3], offsets: [u32; 3]) -> Vec<u32> {
    const VOID: u32 = 1;
    const BOOL: u32 = 2;
    const UINT: u32 = 3;
    const BUFFER_UINT: u32 = 8;
    const PUSH_UINT: u32 = 11;
    const METADATA: u32 = 12;
    const SOURCE_BUFFER: u32 = 13;
    const DEST_BUFFER: u32 = 14;
    const PUSH: u32 = 15;
    const INVOCATION: u32 = 16;
    const MAIN: u32 = 17;
    const U3: u32 = 18;
    const ZERO: u32 = 20;
    const ONE: u32 = ZERO + 1;
    const TWO: u32 = ZERO + 2;
    const THREE: u32 = ZERO + 3;
    const FOUR: u32 = ZERO + 4;
    const HIGH: u32 = 28;
    const NEXT_HIGH: u32 = 29;
    const OFFSET_MASK: u32 = 30;
    let mut m = Module {
        words: vec![0x07230203, 0x00010000, 0, 0, 0],
        next_id: 37,
    };

    m.emit(17, &[1]); // Shader
    m.emit(14, &[0, 1]); // Logical, GLSL450
    m.emit(15, &[5, MAIN, u32::from_le_bytes(*b"main"), 0, INVOCATION]);
    m.emit(16, &[MAIN, 17, 64, 1, 1]);
    m.emit(71, &[5, 6, 4]); // Runtime array stride
    m.emit(71, &[6, 3]); // BufferBlock
    m.emit(72, &[6, 0, 35, 0]);
    m.emit(71, &[9, 2]); // Push constant block
    for (member, offset) in offsets.into_iter().enumerate() {
        m.emit(72, &[9, member as u32, 35, offset]);
    }
    for (variable, (set, binding)) in [METADATA, SOURCE_BUFFER, DEST_BUFFER]
        .into_iter()
        .zip(bindings)
    {
        m.emit(71, &[variable, 34, set]);
        m.emit(71, &[variable, 33, binding]);
    }
    m.emit(71, &[INVOCATION, 11, 28]); // BuiltIn GlobalInvocationId
    m.emit(19, &[VOID]);
    m.emit(20, &[BOOL]);
    m.emit(21, &[UINT, 32, 0]);
    m.emit(33, &[4, VOID]);
    m.emit(29, &[5, UINT]);
    m.emit(30, &[6, 5]);
    m.emit(32, &[7, 2, 6]);
    m.emit(32, &[BUFFER_UINT, 2, UINT]);
    m.emit(30, &[9, UINT, UINT, UINT]);
    m.emit(32, &[10, 9, 9]);
    m.emit(32, &[PUSH_UINT, 9, UINT]);
    m.emit(23, &[U3, UINT, 3]);
    m.emit(32, &[19, 1, U3]);
    for value in 0..8 {
        m.emit(43, &[UINT, ZERO + value, value]);
    }
    for (id, value) in [
        (HIGH, 0x8000_0000),
        (NEXT_HIGH, 0x4000_0000),
        (OFFSET_MASK, 0x3fff_ffff),
    ] {
        m.emit(43, &[UINT, id, value]);
    }
    for variable in [METADATA, SOURCE_BUFFER, DEST_BUFFER] {
        m.emit(59, &[7, variable, 2]);
    }
    m.emit(59, &[10, PUSH, 9]);
    m.emit(59, &[19, INVOCATION, 1]);
    m.emit(54, &[VOID, MAIN, 0, 4]);
    m.emit(248, &[32]);

    let push = |m: &mut Module, index| {
        let pointer = m.result(65, PUSH_UINT, &[PUSH, index]);
        m.result(61, UINT, &[pointer])
    };
    let load = |m: &mut Module, buffer, index| {
        let pointer = m.result(65, BUFFER_UINT, &[buffer, ZERO, index]);
        m.result(61, UINT, &[pointer])
    };

    let thread = m.result(61, U3, &[INVOCATION]);
    let thread = m.result(81, UINT, &[thread, 0]);
    let count = push(&mut m, ONE);
    let outside = m.result(174, BOOL, &[thread, count]);
    m.emit(247, &[34, 0]);
    m.emit(250, &[outside, 33, 34]);
    m.emit(248, &[33]);
    m.emit(253, &[]);
    m.emit(248, &[34]);

    let start = push(&mut m, ZERO);
    let entry = m.result(128, UINT, &[start, thread]);
    let entry = m.result(132, UINT, &[entry, FOUR]);
    let [src, dst, vertex_limit, instance_limit] = [ZERO, ONE, TWO, THREE].map(|field| {
        let index = m.result(128, UINT, &[entry, field]);
        load(&mut m, METADATA, index)
    });
    let indexed_mask = m.result(199, UINT, &[src, HIGH]);
    let indexed = m.result(171, BOOL, &[indexed_mask, ZERO]);
    let indexed_increment = m.result(169, UINT, &[indexed, ONE, ZERO]);
    let src_base = m.result(199, UINT, &[src, OFFSET_MASK]);
    let dst_base = m.result(199, UINT, &[dst, OFFSET_MASK]);
    let extra = push(&mut m, TWO);
    let argument = |m: &mut Module, field| {
        let index = m.result(128, UINT, &[src_base, field]);
        let address = m.result(132, UINT, &[index, FOUR]);
        let address = m.result(128, UINT, &[address, extra]);
        let index = m.result(134, UINT, &[address, FOUR]);
        load(m, SOURCE_BUFFER, index)
    };
    let [vertex_count, instance_count, first_vertex, fourth] =
        [ZERO, ONE, TWO, THREE].map(|field| argument(&mut m, field));
    let first_instance_index = m.result(128, UINT, &[THREE, indexed_increment]);
    let first_instance = argument(&mut m, first_instance_index);
    let bounds = |m: &mut Module, limit, start, count, bit| {
        let underflow = m.result(176, BOOL, &[limit, start]);
        let bit = m.result(199, UINT, &[dst, bit]);
        let checked = m.result(170, BOOL, &[bit, ZERO]);
        let underflow = m.result(167, BOOL, &[underflow, checked]);
        let remaining = m.result(130, UINT, &[limit, start]);
        let exceeds = m.result(176, BOOL, &[remaining, count]);
        m.result(166, BOOL, &[underflow, exceeds])
    };
    let bad_vertex = bounds(&mut m, vertex_limit, first_vertex, vertex_count, NEXT_HIGH);
    let bad_instance = bounds(&mut m, instance_limit, first_instance, instance_count, HIGH);
    let bad = m.result(166, BOOL, &[bad_vertex, bad_instance]);
    let nonzero_instance = m.result(171, BOOL, &[first_instance, ZERO]);
    let bad = m.result(166, BOOL, &[bad, nonzero_instance]);
    let base_vertex_index = m.result(128, UINT, &[TWO, indexed_increment]);
    let base_vertex = argument(&mut m, base_vertex_index);

    let store = |m: &mut Module, field, value| {
        let index = m.result(128, UINT, &[dst_base, field]);
        let pointer = m.result(65, BUFFER_UINT, &[DEST_BUFFER, ZERO, index]);
        let value = m.result(169, UINT, &[bad, ZERO, value]);
        m.emit(62, &[pointer, value]);
    };
    for (i, value) in [
        base_vertex,
        first_instance,
        ZERO,
        vertex_count,
        instance_count,
        first_vertex,
        fourth,
    ]
    .into_iter()
    .enumerate()
    {
        store(&mut m, ZERO + i as u32, value);
    }
    m.emit(247, &[36, 0]);
    m.emit(250, &[indexed, 35, 36]);
    m.emit(248, &[35]);
    store(&mut m, ZERO + 7, first_instance);
    m.emit(249, &[36]);
    m.emit(248, &[36]);
    m.emit(253, &[]);
    m.emit(56, &[]);
    m.words[3] = m.next_id;
    m.words
}
