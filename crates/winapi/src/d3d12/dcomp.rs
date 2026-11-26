//! DirectComposition window targets and opaque retained window surfaces.
use super::{Guid, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER, UNKNOWN};
use mead_host::linux_x11::{CompositionLayer, CompositionMode, RoundedClip, SoftBorder};
use std::{
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, LazyLock, Mutex, Weak,
    },
};

const DEVICE: Guid = Guid(
    0xc37ea93a,
    0xe7aa,
    0x450d,
    [0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3],
);
const TARGET: Guid = Guid(
    0xeacdd04c,
    0x117e,
    0x4e17,
    [0x88, 0xf4, 0xd1, 0xb1, 0x2b, 0x0e, 0x3d, 0x89],
);
const VISUAL: Guid = Guid(
    0x4d93059d,
    0x097b,
    0x4651,
    [0x9a, 0x60, 0xf0, 0xf2, 0x51, 0x16, 0xe2, 0xf3],
);
const TRANSLATE: Guid = Guid(
    0x06791122,
    0xc6f0,
    0x417d,
    [0x83, 0x23, 0x26, 0x9e, 0x98, 0x7f, 0x59, 0x54],
);
const TRANSLATE_3D: Guid = Guid(
    0x91636d4b, 0x9ba1, 0x4532, [0xaa, 0xf7, 0xe3, 0x34, 0x49, 0x94, 0xd7, 0x88],
);
const TRANSFORM: Guid = Guid(
    0xfd55faa7,
    0x37e0,
    0x4c20,
    [0x95, 0xd2, 0x9b, 0xe4, 0x5b, 0xc3, 0x3f, 0x55],
);
const TRANSFORM_3D: Guid = Guid(
    0x71185722,
    0x246b,
    0x41f2,
    [0xaa, 0xd1, 0x04, 0x43, 0xf7, 0xf4, 0xbf, 0xc2],
);
const EFFECT: Guid = Guid(
    0xec81b08f,
    0xbfcb,
    0x4e8d,
    [0xb1, 0x93, 0xa9, 0x15, 0x58, 0x79, 0x99, 0xe8],
);
const COMMIT_FAILED: i32 = 0x8000_4005u32 as i32;
const CLIP: Guid = Guid(
    0x64ac3703, 0x9d3f, 0x45ec, [0xa1, 0x09, 0x7c, 0xac, 0x0e, 0x7a, 0x13, 0xa7],
);
const RECTANGLE_CLIP: Guid = Guid(
    0x9842ad7d, 0xd9cf, 0x4908, [0xae, 0xd7, 0x48, 0xb5, 0x1d, 0xa5, 0xe7, 0xc2],
);
const CLIP_LIMIT: f32 = 2_097_152.0;
const MATRIX_TRANSFORM: Guid = Guid(
    0x16cdff07, 0xc503, 0x419c, [0x83, 0xf2, 0x09, 0x65, 0xc7, 0xaf, 0x1f, 0xa6],
);
const MATRIX_TRANSFORM_3D: Guid = Guid(
    0x4b3363f0, 0x643b, 0x41b7, [0xb6, 0xe0, 0xcc, 0xf2, 0x2d, 0x34, 0x46, 0x7c],
);
const IDENTITY_LINEAR: [f32; 4] = [1., 0., 0., 1.];
const ANIMATION: Guid = Guid(
    0xcbfd91d9, 0x51b2, 0x45e4, [0xb3, 0xde, 0xd1, 0x9c, 0xcf, 0xb8, 0x63, 0xc5],
);

type Scene = Mutex<Vec<Weak<Target>>>;

struct Target {
    hwnd: usize,
    topmost: bool,
    root: Mutex<Option<Arc<Visual>>>,
    rendered: Mutex<bool>,
}

type Visual = Mutex<VisualState>;
type TranslationOffset = Arc<Mutex<TranslationProperties>>;
type TranslationGroup = Arc<[TranslationOffset]>;

#[derive(Clone, Default)]
struct Animation {
    begin: Option<u64>,
    segments: Vec<(f64, Segment)>,
}

#[derive(Clone, Copy)]
enum Segment {
    Cubic([f32; 4]),
    Sinusoidal([f32; 4]),
    Repeat(f64),
    End(f32),
}

struct AnimationBinding {
    curve: Animation,
    first_frame: Option<u64>,
}

impl Animation {
    fn add(&mut self, offset: f64, segment: Segment) -> i32 {
        if !offset.is_finite() || offset < 0.
            || self.segments.last().is_some_and(|&(previous, segment)| {
                offset <= previous || matches!(segment, Segment::End(_))
            })
        {
            return E_INVALIDARG;
        }
        if let Segment::Repeat(duration) = segment {
            if self.segments.is_empty() || !duration.is_finite() || duration <= 0. || duration > offset {
                return E_INVALIDARG;
            }
        }
        self.segments.push((offset, segment));
        0
    }

    fn sample(&self, mut time: f64) -> Option<f32> {
        let mut segments = self.segments.as_slice();
        loop {
            let index = segments.partition_point(|&(begin, _)| begin <= time).checked_sub(1)?;
            let (begin, segment) = segments[index];
            let local = time - begin;
            let value = match segment {
                Segment::Cubic([constant, linear, quadratic, cubic]) => {
                    ((f64::from(cubic) * local + f64::from(quadratic)) * local
                        + f64::from(linear)) * local + f64::from(constant)
                }
                Segment::Sinusoidal([bias, amplitude, frequency, phase]) => {
                    let angle = std::f64::consts::TAU * f64::from(frequency) * local
                        + f64::from(phase).to_radians();
                    f64::from(bias) + f64::from(amplitude) * angle.sin()
                }
                Segment::Repeat(duration) => {
                    time = begin - duration + local.rem_euclid(duration);
                    segments = &segments[..index];
                    continue;
                }
                Segment::End(value) => f64::from(value),
            } as f32;
            return value.is_finite().then_some(value);
        }
    }
}

impl AnimationBinding {
    fn value(&mut self, now: u64) -> Option<f32> {
        let begin = self.curve.begin.unwrap_or_else(|| *self.first_frame.get_or_insert(now));
        let ticks = now.saturating_sub(begin);
        self.curve.sample(ticks as f64 / crate::host::performance_frequency() as f64)
    }
}

#[derive(Default)]
struct TranslationProperties {
    values: [f32; 2],
    animations: [Option<AnimationBinding>; 2],
}

impl TranslationProperties {
    fn set(&mut self, axis: usize, value: f32) {
        self.values[axis] = value;
        self.animations[axis] = None;
    }

    fn sample(&mut self, now: u64) -> [f32; 2] {
        let mut result = self.values;
        for (value, animation) in result.iter_mut().zip(&mut self.animations) {
            if let Some(sample) = animation.as_mut().and_then(|animation| animation.value(now)) {
                *value = sample;
            }
        }
        result
    }
}

#[derive(Default)]
struct VisualState {
    offset: TranslationProperties,
    content: Option<usize>,
    translation: Translation,
    effect_translation: Translation,
    clip: Option<Clip>,
    children: Vec<Arc<Visual>>,
    parent: Weak<Visual>,
    transform_parent: Weak<Visual>,
    composite_mode: Option<CompositionMode>,
    linear_interpolation: Option<bool>,
    soft_border: Option<bool>,
}

enum Clip {
    Rect([f32; 4]),
    Object(Arc<Mutex<RectangleProperties>>),
}

struct RectangleProperties {
    rectangle: RectangleClip,
    animations: [Option<AnimationBinding>; 12],
}

#[derive(Clone, Copy)]
struct RectangleClip {
    bounds: [f32; 4],
    radii: [[f32; 2]; 4],
}

impl Clip {
    fn rectangle(&self, now: u64) -> RectangleClip {
        match self {
            Self::Rect(bounds) => RectangleClip { bounds: *bounds, radii: [[0.; 2]; 4] },
            Self::Object(properties) => {
                let mut properties = properties.lock().unwrap();
                let mut rectangle = properties.rectangle;
                for (index, (value, animation)) in rectangle.bounds.iter_mut()
                    .chain(rectangle.radii.iter_mut().flatten())
                    .zip(&mut properties.animations).enumerate()
                {
                    if let Some(sample) = animation.as_mut().and_then(|binding| binding.value(now)) {
                        *value = sample.clamp(if index < 4 { -CLIP_LIMIT } else { 0. }, CLIP_LIMIT);
                    }
                }
                rectangle
            }
        }
    }
}

#[derive(Default)]
enum Translation {
    #[default]
    Identity,
    Offset([f32; 2]),
    Object(TranslationOffset),
    Group(TranslationGroup),
}

impl Translation {
    fn sample(&self, now: u64) -> [f32; 2] {
        match self {
            Self::Identity => [0.; 2],
            Self::Offset(offset) => *offset,
            Self::Object(offset) => offset.lock().unwrap().sample(now),
            Self::Group(offsets) => offsets.iter().fold([0.; 2], |[x, y], offset| {
                let [dx, dy] = offset.lock().unwrap().sample(now);
                [x + dx, y + dy]
            }),
        }
    }
}

enum Kind {
    Device {
        rendering_device: ExternalDevice,
        loss_reported: AtomicBool,
        last_frame: AtomicU64,
    },
    Target(Arc<Target>),
    Visual(Arc<Visual>),
    Window(usize),
    Translate(TranslationOffset),
    Translate3D(TranslationOffset),
    Matrix(TranslationOffset),
    Matrix3D(TranslationOffset),
    TransformGroup(TranslationGroup),
    TransformGroup3D(TranslationGroup),
    RectangleClip(Arc<Mutex<RectangleProperties>>),
    Animation(Arc<Mutex<Animation>>),
}

struct ExternalDevice(usize);

impl Drop for ExternalDevice {
    fn drop(&mut self) {
        if self.0 != 0 {
            let release: unsafe extern "win64" fn(usize) -> u32 =
                unsafe { std::mem::transmute(com_slot(self.0, 2)) };
            unsafe { release(self.0) };
        }
    }
}

#[repr(C)]
struct Object {
    table: *const usize,
    refs: AtomicU32,
    scene: Arc<Scene>,
    kind: Kind,
}

unsafe fn com_slot(object: usize, index: usize) -> usize {
    unsafe { (*(object as *const *const usize)).add(index).read() }
}

fn new_object(scene: Arc<Scene>, kind: Kind) -> usize {
    let table = match &kind {
        Kind::Device { .. } => DEVICE_TABLE.as_ptr(),
        Kind::Target(_) => TARGET_TABLE.as_ptr(),
        Kind::Visual(_) => VISUAL_TABLE.as_ptr(),
        Kind::Window(_) => WINDOW_TABLE.as_ptr(),
        Kind::Translate(_) => TRANSLATE_TABLE.as_ptr(),
        Kind::Translate3D(_) => TRANSLATE_3D_TABLE.as_ptr(),
        Kind::Matrix(_) => MATRIX_TABLE.as_ptr(),
        Kind::Matrix3D(_) => MATRIX_3D_TABLE.as_ptr(),
        Kind::TransformGroup(_) => TRANSFORM_GROUP_TABLE.as_ptr(),
        Kind::TransformGroup3D(_) => TRANSFORM_GROUP_3D_TABLE.as_ptr(),
        Kind::RectangleClip(_) => RECTANGLE_CLIP_TABLE.as_ptr(),
        Kind::Animation(_) => ANIMATION_TABLE.as_ptr(),
    };
    Box::into_raw(Box::new(Object {
        table,
        refs: AtomicU32::new(1),
        scene,
        kind,
    })) as usize
}

unsafe extern "win64" fn add_ref(this: &Object) -> u32 {
    this.refs.fetch_add(1, Ordering::Relaxed) + 1
}
unsafe extern "win64" fn release(this: *mut Object) -> u32 {
    let count = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if count == 0 {
        unsafe { drop(Box::from_raw(this)) };
    }
    count
}
unsafe extern "win64" fn query(this: &Object, iid: *const Guid, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    let Some(iid) = (unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    let supported = match this.kind {
        Kind::Device { .. } => *iid == DEVICE,
        Kind::Target(_) => *iid == TARGET,
        Kind::Visual(_) => *iid == VISUAL,
        Kind::Window(_) => false,
        Kind::Translate(_) => [TRANSLATE, TRANSFORM, TRANSFORM_3D, EFFECT].contains(iid),
        Kind::Translate3D(_) => [TRANSLATE_3D, TRANSFORM_3D, EFFECT].contains(iid),
        Kind::Matrix(_) => [MATRIX_TRANSFORM, TRANSFORM, TRANSFORM_3D, EFFECT].contains(iid),
        Kind::Matrix3D(_) => [MATRIX_TRANSFORM_3D, TRANSFORM_3D, EFFECT].contains(iid),
        Kind::TransformGroup(_) => [TRANSFORM, TRANSFORM_3D, EFFECT].contains(iid),
        Kind::TransformGroup3D(_) => [TRANSFORM_3D, EFFECT].contains(iid),
        Kind::RectangleClip(_) => [CLIP, RECTANGLE_CLIP].contains(iid),
        Kind::Animation(_) => *iid == ANIMATION,
    };
    if *iid != UNKNOWN && !supported {
        return E_NOINTERFACE;
    }
    unsafe {
        add_ref(this);
        out.write(ptr::from_ref(this) as usize);
    }
    0
}

pub(crate) unsafe extern "win64" fn DCompositionCreateDevice(
    rendering_device: usize,
    iid: *const Guid,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    let Some(iid) = (unsafe { iid.as_ref() }) else {
        return E_INVALIDARG;
    };
    if ![UNKNOWN, DEVICE].contains(iid) {
        return E_NOINTERFACE;
    }
    // A target that only hosts existing window surfaces needs no DXGI
    // allocation device. Chromium uses a device with this null argument.
    let mut dxgi = 0;
    if rendering_device != 0 {
        let query: unsafe extern "win64" fn(usize, *const Guid, *mut usize) -> i32 =
            unsafe { std::mem::transmute(com_slot(rendering_device, 0)) };
        let result = unsafe { query(rendering_device, &super::d3d11::DXGI_DEVICE, &mut dxgi) };
        if result < 0 || dxgi == 0 {
            return E_INVALIDARG;
        }
    }
    unsafe {
        out.write(new_object(
            Arc::default(),
            Kind::Device {
                rendering_device: ExternalDevice(dxgi),
                loss_reported: AtomicBool::new(false),
                last_frame: AtomicU64::new(0),
            },
        ))
    };
    0
}

unsafe extern "win64" fn create_target(
    this: &Object,
    hwnd: usize,
    topmost: i32,
    out: *mut usize,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    if mead_host::linux_x11::window_xid(hwnd).is_none() {
        return E_INVALIDARG;
    }
    let mut targets = this.scene.lock().unwrap();
    targets.retain(|target| target.strong_count() != 0);
    let topmost = topmost != 0;
    if targets
        .iter()
        .filter_map(Weak::upgrade)
        .any(|target| target.hwnd == hwnd && target.topmost == topmost)
    {
        return 0x8898_0800u32 as i32; // DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED
    }
    let target = Arc::new(Target {
        hwnd,
        topmost,
        root: Mutex::new(None),
        rendered: Mutex::new(false),
    });
    targets.push(Arc::downgrade(&target));
    unsafe { out.write(new_object(this.scene.clone(), Kind::Target(target))) };
    0
}

unsafe extern "win64" fn create_visual(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(new_object(this.scene.clone(), Kind::Visual(Arc::default()))) };
    0
}

unsafe extern "win64" fn window_surface(this: &Object, hwnd: usize, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write(0) };
    if mead_host::linux_x11::window_xid(hwnd).is_none() {
        return E_INVALIDARG;
    }
    unsafe { out.write(new_object(this.scene.clone(), Kind::Window(hwnd))) };
    0
}

unsafe fn member<'a>(this: &Object, other: usize, table: &[usize]) -> Option<&'a Object> {
    if other == 0 || unsafe { (other as *const usize).read() } != table.as_ptr() as usize {
        return None;
    }
    let other = unsafe { &*(other as *const Object) };
    Arc::ptr_eq(&this.scene, &other.scene).then_some(other)
}

unsafe fn visual(this: &Object, other: usize) -> Option<Arc<Visual>> {
    let Kind::Visual(node) = &unsafe { member(this, other, &*VISUAL_TABLE) }?.kind else {
        return None;
    };
    Some(node.clone())
}

unsafe extern "win64" fn set_root(this: &Object, root: usize) -> i32 {
    let Kind::Target(target) = &this.kind else {
        return E_INVALIDARG;
    };
    let root = if root == 0 {
        None
    } else {
        let Some(root) = (unsafe { visual(this, root) }) else {
            return E_INVALIDARG;
        };
        Some(root)
    };
    let _scene = this.scene.lock().unwrap();
    if root
        .as_ref()
        .is_some_and(|root| root.lock().unwrap().parent.strong_count() != 0)
    {
        return E_INVALIDARG;
    }
    *target.root.lock().unwrap() = root;
    0
}
unsafe extern "win64" fn set_content(this: &Object, content: usize) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    let content = if content == 0 {
        None
    } else {
        let Some(other) = (unsafe { member(this, content, &*WINDOW_TABLE) }) else {
            return E_NOTIMPL;
        };
        let Kind::Window(hwnd) = other.kind else {
            return E_INVALIDARG;
        };
        Some(hwnd)
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().content = content;
    0
}

unsafe extern "win64" fn set_composite_mode(this: &Object, mode: u32) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let composite_mode = match mode {
        0 => Some(CompositionMode::SourceOver),
        1 => Some(CompositionMode::Invert),
        2 => Some(CompositionMode::Subtract),
        u32::MAX => None, // INHERIT
        _ => return E_INVALIDARG,
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().composite_mode = composite_mode;
    0
}

unsafe extern "win64" fn set_interpolation_mode(this: &Object, mode: u32) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let linear = match mode {
        0 => Some(false),
        1 => Some(true),
        u32::MAX => None,
        _ => return E_INVALIDARG,
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().linear_interpolation = linear;
    0
}

unsafe extern "win64" fn set_border_mode(this: &Object, mode: u32) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let soft = match mode {
        0 => Some(true),
        1 => Some(false),
        u32::MAX => None,
        _ => return E_INVALIDARG,
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().soft_border = soft;
    0
}
fn set_offset(this: &Object, axis: usize, value: f32) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    if !value.is_finite() {
        return E_INVALIDARG;
    }
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().offset.set(axis, value);
    0
}
unsafe extern "win64" fn set_x(this: &Object, value: f32) -> i32 {
    set_offset(this, 0, value)
}
unsafe extern "win64" fn set_y(this: &Object, value: f32) -> i32 {
    set_offset(this, 1, value)
}

unsafe extern "win64" fn set_offset_animation<const AXIS: usize>(this: &Object, animation: usize) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let _scene = this.scene.lock().unwrap();
    let binding = match unsafe { bind_animation(this, animation) } {
        Ok(binding) => binding,
        Err(error) => return error,
    };
    node.lock().unwrap().offset.animations[AXIS] = binding;
    0
}

unsafe fn bind_animation(this: &Object, animation: usize) -> Result<Option<AnimationBinding>, i32> {
    if animation == 0 {
        return Ok(None);
    }
    let object = unsafe { member(this, animation, &*ANIMATION_TABLE) }.ok_or(E_INVALIDARG)?;
    let Kind::Animation(animation) = &object.kind else { return Err(E_INVALIDARG) };
    let curve = animation.lock().unwrap().clone();
    if curve.segments.is_empty() {
        return Err(E_INVALIDARG);
    }
    Ok(Some(AnimationBinding { curve, first_frame: None }))
}

unsafe extern "win64" fn create_translate(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let transform = new_object(this.scene.clone(), Kind::Translate(Arc::default()));
    unsafe { out.write(transform) };
    0
}

unsafe extern "win64" fn create_translate_3d(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let transform = new_object(this.scene.clone(), Kind::Translate3D(Arc::default()));
    unsafe { out.write_unaligned(transform) };
    0
}

fn set_translate_offset(this: &Object, axis: usize, value: f32) -> i32 {
    let (Kind::Translate(offset) | Kind::Translate3D(offset)) = &this.kind else {
        return E_INVALIDARG;
    };
    if !value.is_finite() {
        return E_INVALIDARG;
    }
    let _scene = this.scene.lock().unwrap();
    offset.lock().unwrap().set(axis, value);
    0
}

unsafe extern "win64" fn translate_x(this: &Object, value: f32) -> i32 {
    set_translate_offset(this, 0, value)
}

unsafe extern "win64" fn translate_y(this: &Object, value: f32) -> i32 {
    set_translate_offset(this, 1, value)
}

unsafe extern "win64" fn translate_animation<const AXIS: usize>(this: &Object, animation: usize) -> i32 {
    let (Kind::Translate(offset) | Kind::Translate3D(offset)) = &this.kind else { return E_INVALIDARG };
    unsafe { set_translation_animation(this, offset, AXIS, animation) }
}

unsafe extern "win64" fn translate_z(this: &Object, value: f32) -> i32 {
    if !matches!(&this.kind, Kind::Translate3D(_)) || !value.is_finite() {
        return E_INVALIDARG;
    }
    if value == 0.0 { 0 } else { E_NOTIMPL }
}

unsafe extern "win64" fn translate_z_animation(this: &Object, animation: usize) -> i32 {
    if !matches!(&this.kind, Kind::Translate3D(_)) {
        return E_INVALIDARG;
    }
    match unsafe { bind_animation(this, animation) } {
        Ok(None) => 0,
        Ok(Some(_)) => E_NOTIMPL,
        Err(error) => error,
    }
}

unsafe fn set_translation_animation(
    this: &Object, offset: &TranslationOffset, axis: usize, animation: usize,
) -> i32 {
    let _scene = this.scene.lock().unwrap();
    match unsafe { bind_animation(this, animation) } {
        Ok(binding) => {
            offset.lock().unwrap().animations[axis] = binding;
            0
        }
        Err(error) => error,
    }
}

fn set_translation(this: &Object, translation: Translation) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().translation = translation;
    0
}

unsafe extern "win64" fn set_transform_object(this: &Object, transform: usize) -> i32 {
    match unsafe { object_translation(this, transform, false) } {
        Ok(translation) => set_translation(this, translation),
        Err(error) => error,
    }
}

unsafe extern "win64" fn set_effect(this: &Object, effect: usize) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let translation = match unsafe { object_translation(this, effect, true) } {
        Ok(translation) => translation,
        Err(error) => return error,
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().effect_translation = translation;
    0
}

unsafe fn object_translation(this: &Object, transform: usize, allow_3d: bool) -> Result<Translation, i32> {
    if transform == 0 {
        return Ok(Translation::Identity);
    }
    let Some(transform) = (unsafe { transform_member(this, transform, allow_3d) }) else {
        return Err(E_INVALIDARG);
    };
    match &transform.kind {
        Kind::Translate(offset) | Kind::Matrix(offset) | Kind::Translate3D(offset) | Kind::Matrix3D(offset) => {
            Ok(Translation::Object(offset.clone()))
        }
        Kind::TransformGroup(offsets) | Kind::TransformGroup3D(offsets) => {
            Ok(Translation::Group(offsets.clone()))
        }
        _ => Err(E_INVALIDARG),
    }
}

unsafe fn transform_member(this: &Object, transform: usize, allow_3d: bool) -> Option<&Object> {
    let planar = unsafe {
        member(this, transform, &*TRANSLATE_TABLE)
            .or_else(|| member(this, transform, &*MATRIX_TABLE))
            .or_else(|| member(this, transform, &*TRANSFORM_GROUP_TABLE))
    };
    if planar.is_some() || !allow_3d {
        return planar;
    }
    unsafe {
        member(this, transform, &*TRANSLATE_3D_TABLE)
            .or_else(|| member(this, transform, &*MATRIX_3D_TABLE))
            .or_else(|| member(this, transform, &*TRANSFORM_GROUP_3D_TABLE))
    }
}

unsafe extern "win64" fn create_transform_group(
    this: &Object, transforms: *const usize, count: u32, out: *mut usize,
) -> i32 {
    unsafe { create_translation_group(this, transforms, count, out, false) }
}

unsafe extern "win64" fn create_transform_group_3d(
    this: &Object, transforms: *const usize, count: u32, out: *mut usize,
) -> i32 {
    unsafe { create_translation_group(this, transforms, count, out, true) }
}

unsafe fn create_translation_group(
    this: &Object, transforms: *const usize, count: u32, out: *mut usize, allow_3d: bool,
) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(0) };
    if transforms.is_null() || count == 0 {
        return E_INVALIDARG;
    }
    let mut offsets = Vec::new();
    for index in 0..count as usize {
        let transform = unsafe { transforms.add(index).read_unaligned() };
        let Some(transform) = (unsafe { transform_member(this, transform, allow_3d) }) else {
            return E_INVALIDARG;
        };
        let members = match &transform.kind {
            Kind::Translate(offset) | Kind::Matrix(offset) | Kind::Translate3D(offset) | Kind::Matrix3D(offset) => {
                std::slice::from_ref(offset)
            }
            Kind::TransformGroup(offsets) | Kind::TransformGroup3D(offsets) => offsets.as_ref(),
            _ => return E_INVALIDARG,
        };
        if offsets.try_reserve(members.len()).is_err() {
            return 0x8007_000eu32 as i32; // E_OUTOFMEMORY
        }
        offsets.extend(members.iter().cloned());
    }
    let kind = if allow_3d { Kind::TransformGroup3D(offsets.into()) } else { Kind::TransformGroup(offsets.into()) };
    unsafe { out.write_unaligned(new_object(this.scene.clone(), kind)) };
    0
}

unsafe extern "win64" fn set_transform_matrix(this: &Object, matrix: *const [f32; 6]) -> i32 {
    match unsafe { matrix_translation(matrix) } {
        Ok(offset) => set_translation(this, Translation::Offset(offset)),
        Err(error) => error,
    }
}

unsafe fn matrix_translation(matrix: *const [f32; 6]) -> Result<[f32; 2], i32> {
    if matrix.is_null() {
        return Err(E_INVALIDARG);
    }
    let [m11, m12, m21, m22, x, y] = unsafe { matrix.read_unaligned() };
    if ![m11, m12, m21, m22, x, y].into_iter().all(f32::is_finite) {
        return Err(E_INVALIDARG);
    }
    if [m11, m12, m21, m22] != IDENTITY_LINEAR {
        return Err(E_NOTIMPL);
    }
    Ok([x, y])
}

unsafe extern "win64" fn create_matrix_transform(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(new_object(this.scene.clone(), Kind::Matrix(Arc::default()))) };
    0
}

unsafe extern "win64" fn set_matrix(this: &Object, matrix: *const [f32; 6]) -> i32 {
    let Kind::Matrix(offset) = &this.kind else { return E_INVALIDARG };
    let value = match unsafe { matrix_translation(matrix) } {
        Ok(value) => value,
        Err(error) => return error,
    };
    let _scene = this.scene.lock().unwrap();
    *offset.lock().unwrap() = TranslationProperties { values: value, ..TranslationProperties::default() };
    0
}

unsafe extern "win64" fn create_matrix_3d(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(new_object(this.scene.clone(), Kind::Matrix3D(Arc::default()))) };
    0
}

unsafe extern "win64" fn set_matrix_3d(this: &Object, matrix: *const [f32; 16]) -> i32 {
    let Kind::Matrix3D(offset) = &this.kind else { return E_INVALIDARG };
    if matrix.is_null() {
        return E_INVALIDARG;
    }
    let matrix = unsafe { matrix.read_unaligned() };
    if !matrix.iter().all(|value| value.is_finite()) {
        return E_INVALIDARG;
    }
    for (index, &value) in matrix.iter().enumerate() {
        let identity = if index % 5 == 0 { 1.0 } else { 0.0 };
        if !matches!(index, 12 | 13) && value != identity {
            return E_NOTIMPL;
        }
    }
    let _scene = this.scene.lock().unwrap();
    *offset.lock().unwrap() = TranslationProperties {
        values: [matrix[12], matrix[13]],
        ..TranslationProperties::default()
    };
    0
}

fn matrix_element(this: &Object, row: i32, column: i32) -> Result<(&TranslationOffset, bool), i32> {
    let (offset, last_row, last_column) = match &this.kind {
        Kind::Matrix(offset) => (offset, 2, 1),
        Kind::Matrix3D(offset) => (offset, 3, 3),
        _ => return Err(E_INVALIDARG),
    };
    if !(0..=last_row).contains(&row) || !(0..=last_column).contains(&column) {
        return Err(E_INVALIDARG);
    }
    Ok((offset, row == last_row && column < 2))
}

unsafe extern "win64" fn set_matrix_element(this: &Object, row: i32, column: i32, value: f32) -> i32 {
    let Ok((offset, translation)) = matrix_element(this, row, column) else { return E_INVALIDARG };
    if !value.is_finite() {
        return E_INVALIDARG;
    }
    if !translation {
        let identity = if row == column { 1.0 } else { 0.0 };
        return if value == identity { 0 } else { E_NOTIMPL };
    }
    let _scene = this.scene.lock().unwrap();
    offset.lock().unwrap().set(column as usize, value);
    0
}

unsafe extern "win64" fn set_matrix_animation(
    this: &Object, row: i32, column: i32, animation: usize,
) -> i32 {
    let Ok((offset, translation)) = matrix_element(this, row, column) else { return E_INVALIDARG };
    if !translation {
        return if animation == 0 { 0 } else { E_NOTIMPL };
    }
    unsafe { set_translation_animation(this, offset, column as usize, animation) }
}

unsafe extern "win64" fn add_visual(
    this: &Object,
    child: usize,
    above: i32,
    reference: usize,
) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    let Some(child) = (unsafe { visual(this, child) }) else {
        return E_INVALIDARG;
    };
    let reference = if reference == 0 {
        None
    } else {
        let Some(reference) = (unsafe { visual(this, reference) }) else {
            return E_INVALIDARG;
        };
        Some(reference)
    };
    let _scene = this.scene.lock().unwrap();
    if child.lock().unwrap().parent.strong_count() != 0 {
        return E_INVALIDARG;
    }
    let mut ancestor = Some(node.clone());
    while let Some(parent) = ancestor {
        if Arc::ptr_eq(&child, &parent) {
            return E_INVALIDARG;
        }
        ancestor = parent.lock().unwrap().parent.upgrade();
    }
    let mut state = node.lock().unwrap();
    if state
        .children
        .iter()
        .any(|other| Arc::ptr_eq(other, &child))
    {
        return E_INVALIDARG;
    }
    let index = if let Some(reference) = reference {
        let Some(index) = state
            .children
            .iter()
            .position(|other| Arc::ptr_eq(other, &reference))
        else {
            return E_INVALIDARG;
        };
        index + usize::from(above != 0)
    } else if above != 0 {
        state.children.len()
    } else {
        0
    };
    child.lock().unwrap().parent = Arc::downgrade(node);
    state.children.insert(index, child);
    0
}
unsafe extern "win64" fn remove_visual(this: &Object, child: usize) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    let Some(child) = (unsafe { visual(this, child) }) else {
        return E_INVALIDARG;
    };
    let _scene = this.scene.lock().unwrap();
    let mut state = node.lock().unwrap();
    let Some(index) = state
        .children
        .iter()
        .position(|other| Arc::ptr_eq(other, &child))
    else {
        return E_INVALIDARG;
    };
    state.children.remove(index);
    child.lock().unwrap().parent = Weak::new();
    0
}
unsafe extern "win64" fn remove_all(this: &Object) -> i32 {
    let Kind::Visual(node) = &this.kind else {
        return E_INVALIDARG;
    };
    let _scene = this.scene.lock().unwrap();
    for child in node.lock().unwrap().children.drain(..) {
        child.lock().unwrap().parent = Weak::new();
    }
    0
}

fn replace_clip(this: &Object, clip: Option<Clip>) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().clip = clip;
    0
}

unsafe extern "win64" fn set_clip_object(this: &Object, clip: usize) -> i32 {
    if clip == 0 {
        return replace_clip(this, None);
    }
    let Some(object) = (unsafe { member(this, clip, &*RECTANGLE_CLIP_TABLE) }) else {
        return E_INVALIDARG;
    };
    let Kind::RectangleClip(rect) = &object.kind else { return E_INVALIDARG };
    replace_clip(this, Some(Clip::Object(rect.clone())))
}

unsafe extern "win64" fn set_clip_rect(this: &Object, rect: *const [f32; 4]) -> i32 {
    if rect.is_null() {
        return E_INVALIDARG;
    }
    let rect = unsafe { rect.read_unaligned() };
    if !rect.into_iter().all(f32::is_finite) {
        return E_INVALIDARG;
    }
    replace_clip(this, Some(Clip::Rect(rect)))
}

unsafe extern "win64" fn create_rectangle_clip(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let bounds = Arc::new(Mutex::new(RectangleProperties {
        rectangle: RectangleClip {
            bounds: [-CLIP_LIMIT, -CLIP_LIMIT, CLIP_LIMIT, CLIP_LIMIT],
            radii: [[0.; 2]; 4],
        },
        animations: [const { None }; 12],
    }));
    unsafe { out.write_unaligned(new_object(this.scene.clone(), Kind::RectangleClip(bounds))) };
    0
}

unsafe extern "win64" fn set_clip_edge<const EDGE: usize>(this: &Object, value: f32) -> i32 {
    let Kind::RectangleClip(bounds) = &this.kind else { return E_INVALIDARG };
    if value.is_nan() {
        return E_INVALIDARG;
    }
    let _scene = this.scene.lock().unwrap();
    let mut properties = bounds.lock().unwrap();
    properties.rectangle.bounds[EDGE] = value.clamp(-CLIP_LIMIT, CLIP_LIMIT);
    properties.animations[EDGE] = None;
    0
}

unsafe extern "win64" fn set_clip_radius<const CORNER: usize, const AXIS: usize>(
    this: &Object, value: f32,
) -> i32 {
    let Kind::RectangleClip(rectangle) = &this.kind else { return E_INVALIDARG };
    if value.is_nan() {
        return E_INVALIDARG;
    }
    let _scene = this.scene.lock().unwrap();
    let mut properties = rectangle.lock().unwrap();
    properties.rectangle.radii[CORNER][AXIS] = value.clamp(0., CLIP_LIMIT);
    properties.animations[4 + CORNER * 2 + AXIS] = None;
    0
}

unsafe extern "win64" fn set_clip_animation<const PROPERTY: usize>(this: &Object, animation: usize) -> i32 {
    let Kind::RectangleClip(rectangle) = &this.kind else { return E_INVALIDARG };
    let _scene = this.scene.lock().unwrap();
    match unsafe { bind_animation(this, animation) } {
        Ok(binding) => {
            rectangle.lock().unwrap().animations[PROPERTY] = binding;
            0
        }
        Err(error) => error,
    }
}
unsafe extern "win64" fn set_transform_parent(this: &Object, parent: usize) -> i32 {
    let Kind::Visual(node) = &this.kind else { return E_INVALIDARG };
    let parent = if parent == 0 {
        Weak::new()
    } else {
        let Some(parent) = (unsafe { visual(this, parent) }) else { return E_INVALIDARG };
        Arc::downgrade(&parent)
    };
    let _scene = this.scene.lock().unwrap();
    node.lock().unwrap().transform_parent = parent;
    0
}

unsafe extern "win64" fn create_animation(this: &Object, out: *mut usize) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(new_object(this.scene.clone(), Kind::Animation(Arc::default()))) };
    0
}

fn edit_animation(this: &Object, edit: impl FnOnce(&mut Animation) -> i32) -> i32 {
    let Kind::Animation(animation) = &this.kind else { return E_INVALIDARG };
    let _scene = this.scene.lock().unwrap();
    edit(&mut animation.lock().unwrap())
}

unsafe extern "win64" fn animation_reset(this: &Object) -> i32 {
    edit_animation(this, |curve| {
        *curve = Animation::default();
        0
    })
}

unsafe extern "win64" fn animation_begin(this: &Object, time: i64) -> i32 {
    if time < 0 {
        return E_INVALIDARG;
    }
    edit_animation(this, |curve| {
        curve.begin = (time != 0).then_some(time as u64);
        0
    })
}

unsafe extern "win64" fn animation_cubic(this: &Object, offset: f64, a: f32, b: f32, c: f32, d: f32) -> i32 {
    let coefficients = [a, b, c, d];
    if !coefficients.into_iter().all(f32::is_finite) {
        return E_INVALIDARG;
    }
    edit_animation(this, |curve| curve.add(offset, Segment::Cubic(coefficients)))
}

unsafe extern "win64" fn animation_sinusoidal(
    this: &Object, offset: f64, bias: f32, amplitude: f32, frequency: f32, phase: f32,
) -> i32 {
    let parameters = [bias, amplitude, frequency, phase];
    if !parameters.into_iter().all(f32::is_finite) {
        return E_INVALIDARG;
    }
    edit_animation(this, |curve| curve.add(offset, Segment::Sinusoidal(parameters)))
}

unsafe extern "win64" fn animation_repeat(this: &Object, offset: f64, duration: f64) -> i32 {
    edit_animation(this, |curve| curve.add(offset, Segment::Repeat(duration)))
}

unsafe extern "win64" fn animation_end(this: &Object, offset: f64, value: f32) -> i32 {
    if !value.is_finite() {
        return E_INVALIDARG;
    }
    edit_animation(this, |curve| curve.add(offset, Segment::End(value)))
}

#[cfg(test)]
fn collect(
    root: &Arc<Visual>,
    layers: &mut Vec<CompositionLayer>,
    origin: [f32; 2],
    budget: &mut usize,
) -> bool {
    collect_at(root, layers, origin, budget, super::display::refresh_clock().0)
}

fn collect_at(
    root: &Arc<Visual>, layers: &mut Vec<CompositionLayer>, origin: [f32; 2],
    budget: &mut usize, now: u64,
) -> bool {
    let mut pending = vec![(root.clone(), 0, None::<[f32; 4]>, CompositionMode::SourceOver, false, false, [0.; 2])];
    let mut ancestors: Vec<(*const Visual, [f32; 2], Option<RoundedClip>)> = Vec::new();
    while let Some((node, depth, inherited_clip, inherited_mode, inherited_linear, inherited_soft, effect_offset)) = pending.pop() {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        ancestors.truncate(depth);
        let identity = Arc::as_ptr(&node);
        let mut node = node.lock().unwrap();
        let mode = node.composite_mode.unwrap_or(inherited_mode);
        let linear = node.linear_interpolation.unwrap_or(inherited_linear);
        let soft = node.soft_border.unwrap_or(inherited_soft);
        let [x, y] = ancestors.iter().rev()
            .find(|(ancestor, _, _)| *ancestor == node.transform_parent.as_ptr())
            .or_else(|| ancestors.last())
            .map_or(origin, |(_, offset, _)| *offset);
        let [dx, dy] = node.translation.sample(now);
        let [ex, ey] = node.effect_translation.sample(now);
        let offset = node.offset.sample(now);
        let transform_offset = [x + offset[0] + dx, y + offset[1] + dy];
        let effect_offset = [effect_offset[0] + ex, effect_offset[1] + ey];
        let offsets = [transform_offset[0] + effect_offset[0], transform_offset[1] + effect_offset[1]];
        let mut rounded = None;
        let clip = match (inherited_clip, node.clip.as_ref().map(|clip| clip.rectangle(now))) {
            (parent, None) => parent,
            (parent, Some(RectangleClip { bounds: [left, top, right, bottom], mut radii })) => {
                let [x, y] = offsets;
                let local = [left + x, top + y, right + x, bottom + y];
                for [rx, ry] in &mut radii {
                    *rx = rx.min((right - left).max(0.) * 0.5);
                    *ry = ry.min((bottom - top).max(0.) * 0.5);
                    if *rx == 0. || *ry == 0. {
                        *rx = 0.;
                        *ry = 0.;
                    }
                }
                if radii.iter().any(|radius| *radius != [0.; 2]) {
                    rounded = Some(RoundedClip { bounds: local, radii });
                }
                Some(if let Some([left, top, right, bottom]) = parent {
                    [left.max(local[0]), top.max(local[1]), right.min(local[2]), bottom.min(local[3])]
                } else {
                    local
                })
            }
        };
        if clip.is_some_and(|[left, top, right, bottom]| left >= right || top >= bottom) {
            continue;
        }
        if let Some(hwnd) = node.content {
            layers.push(CompositionLayer {
                source: hwnd,
                offset: offsets.map(|component| component.round() as i32),
                clip: clip.map(|rect| rect.map(|edge| (edge - 0.5).ceil() as i32)),
                rounded_clips: ancestors.iter().filter_map(|(_, _, clip)| *clip).chain(rounded).collect(),
                mode,
                sample_offset: offsets.map(|offset| {
                    if linear && offset.is_finite() { offset - offset.round() } else { 0.0 }
                }),
                soft_border: (soft && (linear || mode != CompositionMode::Invert)
                    && offsets.iter().all(|offset| offset.is_finite()))
                    .then_some(SoftBorder { origin: offsets, clip }),
            });
        }
        ancestors.push((identity, transform_offset, rounded));
        pending.extend(
            node.children
                .iter()
                .rev()
                .map(|child| (child.clone(), depth + 1, clip, mode, linear, soft, effect_offset)),
        );
    }
    true
}
fn ordered_targets(scene: &[Weak<Target>]) -> Vec<Arc<Target>> {
    let mut targets: Vec<_> = scene.iter().filter_map(Weak::upgrade).collect();
    targets.sort_unstable_by_key(|target| (target.hwnd, target.topmost));
    targets
}

unsafe extern "win64" fn commit(this: &Object) -> i32 {
    let Kind::Device { ref last_frame, .. } = this.kind else {
        return E_INVALIDARG;
    };
    if device_lost(this) {
        return super::host::Device::REMOVED;
    }
    let mut scene = this.scene.lock().unwrap();
    scene.retain(|entry| entry.strong_count() != 0);
    let now = super::display::refresh_clock().0;
    let targets = ordered_targets(&scene);
    for window_targets in targets.chunk_by(|left, right| left.hwnd == right.hwnd) {
        let hwnd = window_targets[0].hwnd;
        let mut layers = Vec::new();
        for target in window_targets {
            if let Some(root) = target.root.lock().unwrap().as_ref() {
                if !collect_at(root, &mut layers, [0.; 2], &mut 1024, now) {
                    return COMMIT_FAILED;
                }
            }
        }
        if layers.is_empty() && !window_targets.iter().any(|target| *target.rendered.lock().unwrap()) {
            continue;
        }
        let mut rect = [0i32; 4];
        if unsafe { crate::user32::GetClientRect(hwnd, rect.as_mut_ptr().cast()) } == 0 {
            return COMMIT_FAILED;
        }
        if !mead_host::linux_x11::compose_guest_frames(
            hwnd,
            rect[2].max(0) as u32,
            rect[3].max(0) as u32,
            &layers,
        ) {
            return COMMIT_FAILED;
        }
        for target in window_targets {
            *target.rendered.lock().unwrap() = !layers.is_empty();
        }
    }
    last_frame.store(super::display::refresh_clock().0, Ordering::Release);
    0
}

#[repr(C)]
struct FrameStatistics {
    last_frame: u64,
    composition_rate: [u32; 2],
    current_time: u64,
    time_frequency: u64,
    next_estimated_frame: u64,
}

unsafe extern "win64" fn frame_statistics(this: &Object, out: *mut FrameStatistics) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    let Kind::Device { ref last_frame, .. } = this.kind else {
        return E_INVALIDARG;
    };
    let last_frame = last_frame.load(Ordering::Acquire);
    let (current_time, period) = super::display::refresh_clock();
    unsafe {
        out.write_unaligned(FrameStatistics {
            last_frame,
            composition_rate: [crate::user32::DESKTOP_REFRESH_HZ, 1],
            current_time,
            time_frequency: crate::host::performance_frequency() as u64,
            next_estimated_frame: (current_time / period + 1) * period,
        });
    }
    0
}

unsafe extern "win64" fn wait(_this: &Object) -> i32 {
    mead_host::linux_x11::sync_guest_frames();
    0
}
fn device_lost(this: &Object) -> bool {
    let Kind::Device { rendering_device, loss_reported, .. } = &this.kind else {
        return false;
    };
    if !unsafe { super::d3d11::dxgi_device_removed(rendering_device.0) } {
        return false;
    }
    if !loss_reported.swap(true, Ordering::AcqRel) {
        let targets = ordered_targets(&this.scene.lock().unwrap());
        for target in targets {
            unsafe { crate::user32::InvalidateRect(target.hwnd, ptr::null(), 0) };
        }
    }
    true
}

unsafe extern "win64" fn check(this: &Object, out: *mut i32) -> i32 {
    if out.is_null() {
        return E_POINTER;
    }
    unsafe { out.write_unaligned(i32::from(!device_lost(this))) };
    0
}
unsafe extern "win64" fn unsupported(_this: &Object) -> i32 {
    E_NOTIMPL
}

fn table<const N: usize>(slots: &[(usize, *const ())]) -> [usize; N] {
    let mut vtable = [unsupported as *const () as usize; N];
    vtable[..3].copy_from_slice(&[
        query as *const () as usize,
        add_ref as *const () as usize,
        release as *const () as usize,
    ]);
    for &(slot, address) in slots {
        vtable[slot] = address as usize;
    }
    vtable
}
static DEVICE_TABLE: LazyLock<[usize; 27]> = LazyLock::new(|| {
    table(&[
        (3, commit as _),
        (4, wait as _),
        (5, frame_statistics as _),
        (6, create_target as _),
        (7, create_visual as _),
        (11, window_surface as _),
        (12, create_translate as _),
        (16, create_matrix_transform as _),
        (17, create_transform_group as _),
        (18, create_translate_3d as _),
        (21, create_matrix_3d as _),
        (22, create_transform_group_3d as _),
        (24, create_rectangle_clip as _),
        (25, create_animation as _),
        (26, check as _),
    ])
});
static TARGET_TABLE: LazyLock<[usize; 4]> = LazyLock::new(|| table(&[(3, set_root as _)]));
static VISUAL_TABLE: LazyLock<[usize; 20]> = LazyLock::new(|| {
    table(&[
        (3, set_offset_animation::<0> as _),
        (4, set_x as _),
        (5, set_offset_animation::<1> as _),
        (6, set_y as _),
        (7, set_transform_object as _),
        (8, set_transform_matrix as _),
        (9, set_transform_parent as _),
        (10, set_effect as _),
        (11, set_interpolation_mode as _),
        (12, set_border_mode as _),
        (13, set_clip_object as _),
        (14, set_clip_rect as _),
        (15, set_content as _),
        (16, add_visual as _),
        (17, remove_visual as _),
        (18, remove_all as _),
        (19, set_composite_mode as _),
    ])
});
static TRANSLATE_TABLE: LazyLock<[usize; 7]> =
    LazyLock::new(|| table(&[
        (3, translate_animation::<0> as _), (4, translate_x as _),
        (5, translate_animation::<1> as _), (6, translate_y as _),
    ]));
static TRANSLATE_3D_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| table(&[
    (3, translate_animation::<0> as _), (4, translate_x as _),
    (5, translate_animation::<1> as _), (6, translate_y as _),
    (7, translate_z_animation as _), (8, translate_z as _),
]));
static TRANSFORM_GROUP_TABLE: LazyLock<[usize; 3]> = LazyLock::new(|| table(&[]));
static TRANSFORM_GROUP_3D_TABLE: LazyLock<[usize; 3]> = LazyLock::new(|| table(&[]));
static MATRIX_TABLE: LazyLock<[usize; 6]> =
    LazyLock::new(|| table(&[(3, set_matrix as _), (4, set_matrix_animation as _), (5, set_matrix_element as _)]));
static MATRIX_3D_TABLE: LazyLock<[usize; 6]> =
    LazyLock::new(|| table(&[(3, set_matrix_3d as _), (4, set_matrix_animation as _), (5, set_matrix_element as _)]));
static RECTANGLE_CLIP_TABLE: LazyLock<[usize; 27]> = LazyLock::new(|| {
    table(&[
        (3, set_clip_animation::<0> as _),
        (4, set_clip_edge::<0> as _),
        (5, set_clip_animation::<1> as _),
        (6, set_clip_edge::<1> as _),
        (7, set_clip_animation::<2> as _),
        (8, set_clip_edge::<2> as _),
        (9, set_clip_animation::<3> as _),
        (10, set_clip_edge::<3> as _),
        (11, set_clip_animation::<4> as _),
        (12, set_clip_radius::<0, 0> as _),
        (13, set_clip_animation::<5> as _),
        (14, set_clip_radius::<0, 1> as _),
        (15, set_clip_animation::<6> as _),
        (16, set_clip_radius::<1, 0> as _),
        (17, set_clip_animation::<7> as _),
        (18, set_clip_radius::<1, 1> as _),
        (19, set_clip_animation::<8> as _),
        (20, set_clip_radius::<2, 0> as _),
        (21, set_clip_animation::<9> as _),
        (22, set_clip_radius::<2, 1> as _),
        (23, set_clip_animation::<10> as _),
        (24, set_clip_radius::<3, 0> as _),
        (25, set_clip_animation::<11> as _),
        (26, set_clip_radius::<3, 1> as _),
    ])
});
static WINDOW_TABLE: LazyLock<[usize; 3]> = LazyLock::new(|| table(&[]));
static ANIMATION_TABLE: LazyLock<[usize; 9]> = LazyLock::new(|| {
    table(&[
        (3, animation_reset as _),
        (4, animation_begin as _),
        (5, animation_cubic as _),
        (6, animation_sinusoidal as _),
        (7, animation_repeat as _),
        (8, animation_end as _),
    ])
});

#[cfg(test)]
mod tests {
    use super::*;
    use mead_host::linux_x11;

    #[test]
    fn dcomp_reports_loss_of_its_rendering_device() {
        unsafe {
            let mut rendering = 0;
            let status = super::super::d3d11::D3D11CreateDevice(
                ptr::null(), 5, 0, 0x20, ptr::null(), 0, 7,
                &mut rendering, ptr::null_mut(), ptr::null_mut(),
            );
            if status != 0 && std::env::var_os("MEAD_TEST_REQUIRE_VULKAN").is_none() {
                return;
            }
            assert_eq!(status, 0);
            let release_rendering: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(com_slot(rendering, 2));
            let mut device = 0;
            assert_eq!(DCompositionCreateDevice(rendering, &DEVICE, &mut device), 0);
            let owner = &*(device as *const Object);
            let inspect: unsafe extern "win64" fn(&Object, *mut i32) -> i32 =
                std::mem::transmute(com_slot(device, 26));
            let mut valid = 0;
            assert_eq!(inspect(owner, &mut valid), 0);
            assert_eq!(valid, 1);
            super::super::d3d11::simulate_removal(rendering);
            assert_eq!(inspect(owner, &mut valid), 0);
            assert_eq!(valid, 0);
            assert_eq!(commit(owner), super::super::host::Device::REMOVED);
            assert_eq!(release(device as *mut Object), 0);
            assert_eq!(release_rendering(rendering), 0);
        }
    }

    #[test]
    fn rectangle_clip_animations_sample_edges_and_radii() {
        unsafe {
            let mut device = 0;
            assert_eq!(DCompositionCreateDevice(0, &DEVICE, &mut device), 0);
            let owner = &*(device as *const Object);
            let (mut clip, mut animation) = (0, 0);
            assert_eq!(create_rectangle_clip(owner, &mut clip), 0);
            assert_eq!(create_animation(owner, &mut animation), 0);
            let object = &*(clip as *const Object);
            let curve = &*(animation as *const Object);
            assert_eq!(animation_cubic(curve, 0., 2., 2., 0., 0.), 0);
            for slot in [7, 11, 13] {
                let bind: unsafe extern "win64" fn(&Object, usize) -> i32 =
                    std::mem::transmute(com_slot(clip, slot));
                assert_eq!(bind(object, animation), 0);
            }
            assert_eq!(release(animation as *mut Object), 0);
            let Kind::RectangleClip(properties) = &object.kind else { unreachable!() };
            let attached = Clip::Object(properties.clone());
            let frequency = crate::host::performance_frequency() as u64;
            assert_eq!(attached.rectangle(frequency).bounds[2], 2.);
            let later = attached.rectangle(2 * frequency);
            assert_eq!(later.bounds[2], 4.);
            assert_eq!(later.radii[0], [4., 4.]);
            assert_eq!(set_clip_edge::<2>(object, 9.), 0);
            assert_eq!(set_clip_radius::<0, 0>(object, 3.), 0);
            let later = attached.rectangle(3 * frequency);
            assert_eq!(later.bounds[2], 9.);
            assert_eq!(later.radii[0], [3., 6.]);
            assert_eq!(release(clip as *mut Object), 0);
            assert_eq!(release(device as *mut Object), 0);
        }
    }

    #[test]
    fn visual_offset_animation_samples_repeat_and_end_segments() {
        unsafe {
            let mut device = 0;
            assert_eq!(DCompositionCreateDevice(0, &DEVICE, &mut device), 0);
            let owner = &*(device as *const Object);
            let create: unsafe extern "win64" fn(&Object, *mut usize) -> i32 =
                std::mem::transmute(com_slot(device, 25));
            let mut animation = 0;
            assert_eq!(create(owner, &mut animation), 0);
            let curve = &*(animation as *const Object);
            assert_eq!(animation_cubic(curve, 0., 2., 4., 0., 0.), 0);
            assert_eq!(animation_repeat(curve, 2., 2.), 0);
            assert_eq!(animation_end(curve, 4., 18.), 0);
            assert_eq!(animation_end(curve, 5., 20.), E_INVALIDARG);
            let mut node = 0;
            assert_eq!(create_visual(owner, &mut node), 0);
            let visual_object = &*(node as *const Object);
            let bind: unsafe extern "win64" fn(&Object, usize) -> i32 =
                std::mem::transmute(com_slot(node, 3));
            assert_eq!(bind(visual_object, animation), 0);
            let (mut translate, mut matrix, mut group) = (0, 0, 0);
            assert_eq!(create_translate(owner, &mut translate), 0);
            assert_eq!(create_matrix_transform(owner, &mut matrix), 0);
            let translation = &*(translate as *const Object);
            let matrix_object = &*(matrix as *const Object);
            let bind_translation: unsafe extern "win64" fn(&Object, usize) -> i32 =
                std::mem::transmute(com_slot(translate, 3));
            let bind_matrix: unsafe extern "win64" fn(&Object, i32, i32, usize) -> i32 =
                std::mem::transmute(com_slot(matrix, 4));
            assert_eq!(bind_translation(translation, animation), 0);
            assert_eq!(bind_matrix(matrix_object, 2, 0, animation), 0);
            assert_eq!(create_transform_group(owner, [translate, matrix].as_ptr(), 2, &mut group), 0);
            assert_eq!(animation_reset(curve), 0);
            assert_eq!(release(animation as *mut Object), 0);
            let visual = visual(owner, node).unwrap();
            visual.lock().unwrap().content = Some(123);
            let frequency = crate::host::performance_frequency() as u64;
            let start = frequency * 10;
            let sample = |now| {
                let mut layers = Vec::new();
                assert!(collect_at(&visual, &mut layers, [0.; 2], &mut 2, now));
                layers[0].offset[0]
            };
            assert_eq!(sample(start), 2);
            assert_eq!(sample(start + frequency), 6);
            assert_eq!(sample(start + 3 * frequency), 6);
            assert_eq!(sample(start + 4 * frequency), 18);
            assert_eq!(set_x(visual_object, 7.), 0);
            assert_eq!(sample(start + 5 * frequency), 7);
            assert_eq!(set_transform_object(visual_object, group), 0);
            assert_eq!(sample(start + 6 * frequency), 11);
            assert_eq!(sample(start + 7 * frequency), 19);
            assert_eq!(translate_x(translation, 1.), 0);
            assert_eq!(set_matrix_element(matrix_object, 2, 0, 3.), 0);
            assert_eq!(sample(start + 8 * frequency), 11);
            for object in [translate, matrix, group] {
                assert_eq!(release(object as *mut Object), 0);
            }
            assert_eq!(release(node as *mut Object), 0);
            assert_eq!(release(device as *mut Object), 0);
        }
    }

    #[test]
    fn composition_targets_order_non_topmost_before_topmost_per_window() {
        let target = |hwnd, topmost| Arc::new(Target {
            hwnd, topmost, root: Mutex::default(), rendered: Mutex::default(),
        });
        let targets = [target(2, true), target(1, true), target(2, false), target(1, false)];
        let scene: Vec<_> = targets.iter().map(Arc::downgrade).collect();
        let ordered = ordered_targets(&scene);
        let order: Vec<_> = ordered.iter().map(|target| (target.hwnd, target.topmost)).collect();
        assert_eq!(order, [(1, false), (1, true), (2, false), (2, true)]);
    }

    #[test]
    fn dcomp_visual_offsets_and_tree_mutation() {
        unsafe {
            let mut device = 0;
            assert_eq!(DCompositionCreateDevice(0, &DEVICE, &mut device), 0);
            let owner = &*(device as *const Object);
            let statistics: unsafe extern "win64" fn(&Object, *mut FrameStatistics) -> i32 =
                std::mem::transmute(com_slot(device, 5));
            let mut frame = std::mem::MaybeUninit::uninit();
            assert_eq!(statistics(owner, ptr::null_mut()), E_POINTER);
            assert_eq!(statistics(owner, frame.as_mut_ptr()), 0);
            assert_eq!(frame.assume_init_ref().last_frame, 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(statistics(owner, frame.as_mut_ptr()), 0);
            let frame = frame.assume_init();
            assert_eq!(std::mem::size_of::<FrameStatistics>(), 40);
            assert_eq!(frame.composition_rate, [crate::user32::DESKTOP_REFRESH_HZ, 1]);
            assert_eq!(frame.time_frequency, crate::host::performance_frequency() as u64);
            assert!(frame.last_frame > 0 && frame.last_frame <= frame.current_time);
            assert!(frame.next_estimated_frame > frame.current_time);
            let mut root = 0;
            let mut child = 0;
            assert_eq!(create_visual(owner, &mut root), 0);
            assert_eq!(create_visual(owner, &mut child), 0);
            let root_object = &*(root as *const Object);
            let child_object = &*(child as *const Object);
            let surface = new_object(owner.scene.clone(), Kind::Window(123));
            assert_eq!(set_content(child_object, surface), 0);
            assert_eq!(set_x(root_object, 7.), 0);
            assert_eq!(set_x(child_object, 5.), 0);
            assert_eq!(set_y(child_object, -4.), 0);
            assert_eq!(add_visual(root_object, child, 1, 0), 0);
            assert_eq!(add_visual(child_object, root, 0, 0), E_INVALIDARG);
            let mut layers = Vec::new();
            assert!(collect(
                &visual(owner, root).unwrap(),
                &mut layers,
                [0.; 2],
                &mut 10
            ));
            assert_eq!(layers, [CompositionLayer { source: 123, offset: [12, -4], clip: None, rounded_clips: Vec::new(), mode: CompositionMode::SourceOver, sample_offset: [0.0; 2], soft_border: None }]);
            let mode: unsafe extern "win64" fn(&Object, u32) -> i32 =
                std::mem::transmute(com_slot(root, 19));
            assert_eq!(mode(root_object, 1), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].mode, CompositionMode::Invert);
            assert_eq!(mode(child_object, 0), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].mode, CompositionMode::SourceOver);
            assert_eq!(mode(root_object, u32::MAX), 0);
            assert_eq!(mode(child_object, u32::MAX), 0);
            assert_eq!(mode(child_object, 3), E_INVALIDARG);
            let mut transform = 0;
            type Create = unsafe extern "win64" fn(&Object, *mut usize) -> i32;
            let create: Create = std::mem::transmute(com_slot(device, 12));
            assert_eq!(create(owner, &mut transform), 0);
            let transform_object = &*(transform as *const Object);
            let mut base = 0;
            assert_eq!(query(transform_object, &TRANSFORM, &mut base), 0);
            assert_eq!(base, transform);
            assert_eq!(release(base as *mut Object), 1);
            let set_x: unsafe extern "win64" fn(&Object, f32) -> i32 =
                std::mem::transmute(com_slot(transform, 4));
            assert_eq!(set_transform_object(root_object, transform), 0);
            assert_eq!(set_x(transform_object, 3.), 0);
            assert_eq!(translate_y(transform_object, 2.), 0);
            layers.clear();
            assert!(collect(
                &visual(owner, root).unwrap(),
                &mut layers,
                [0.; 2],
                &mut 10
            ));
            assert_eq!(layers, [CompositionLayer { source: 123, offset: [15, -2], clip: None, rounded_clips: Vec::new(), mode: CompositionMode::SourceOver, sample_offset: [0.0; 2], soft_border: None }]);
            let bind_effect: unsafe extern "win64" fn(&Object, usize) -> i32 =
                std::mem::transmute(com_slot(root, 10));
            let mut effect = 0;
            let create_3d: Create = std::mem::transmute(com_slot(device, 18));
            assert_eq!(create_3d(owner, &mut effect), 0);
            let effect_object = &*(effect as *const Object);
            assert_eq!(query(effect_object, &TRANSLATE_3D, &mut base), 0);
            assert_eq!(base, effect);
            assert_eq!(release(base as *mut Object), 1);
            assert_eq!(query(effect_object, &TRANSFORM, &mut base), E_NOINTERFACE);
            assert_eq!(set_transform_object(root_object, effect), E_INVALIDARG);
            let set_z: unsafe extern "win64" fn(&Object, f32) -> i32 =
                std::mem::transmute(com_slot(effect, 8));
            assert_eq!(set_z(effect_object, 0.0), 0);
            assert_eq!(set_z(effect_object, 1.0), E_NOTIMPL);
            assert_eq!(set_x(effect_object, 6.0), 0);
            type CreateGroup = unsafe extern "win64" fn(&Object, *const usize, u32, *mut usize) -> i32;
            let create_3d_group: CreateGroup = std::mem::transmute(com_slot(device, 22));
            let create_matrix_3d: Create = std::mem::transmute(com_slot(device, 21));
            let mut matrix_3d = 0;
            assert_eq!(create_matrix_3d(owner, &mut matrix_3d), 0);
            let matrix_object = &*(matrix_3d as *const Object);
            assert_eq!(query(matrix_object, &MATRIX_TRANSFORM_3D, &mut base), 0);
            assert_eq!(release(base as *mut Object), 1);
            let assign_matrix: unsafe extern "win64" fn(&Object, *const [f32; 16]) -> i32 =
                std::mem::transmute(com_slot(matrix_3d, 3));
            let mut matrix = [1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., 3., 0., 0., 1.];
            assert_eq!(assign_matrix(matrix_object, &matrix), 0);
            matrix[14] = 1.;
            assert_eq!(assign_matrix(matrix_object, &matrix), E_NOTIMPL);
            assert_eq!(set_matrix_element(matrix_object, 3, 1, 2.), 0);
            assert_eq!(set_matrix_element(matrix_object, 4, 1, 0.), E_INVALIDARG);
            let mut effect_group = 0;
            assert_eq!(create_3d_group(owner, [effect, matrix_3d].as_ptr(), 2, &mut effect_group), 0);
            let mut nested_effect = 0;
            assert_eq!(create_3d_group(owner, [effect_group, effect].as_ptr(), 2, &mut nested_effect), 0);
            assert_eq!(set_transform_object(root_object, nested_effect), E_INVALIDARG);
            assert_eq!(bind_effect(root_object, nested_effect), 0);
            assert_eq!(bind_effect(root_object, child), E_INVALIDARG);
            release(effect as *mut Object);
            release(matrix_3d as *mut Object);
            release(effect_group as *mut Object);
            release(nested_effect as *mut Object);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].offset, [30, 0]);
            assert_eq!(bind_effect(root_object, 0), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].offset, [15, -2]);
            let create_group: CreateGroup = std::mem::transmute(com_slot(device, 17));
            let mut group = 0;
            assert_eq!(create_group(owner, [transform, transform].as_ptr(), 2, &mut group), 0);
            let mut nested = 0;
            assert_eq!(create_group(owner, [group, transform].as_ptr(), 2, &mut nested), 0);
            assert_eq!(set_transform_object(root_object, nested), 0);
            assert_eq!(release(group as *mut Object), 0);
            assert_eq!(release(nested as *mut Object), 0);
            assert_eq!(set_x(transform_object, 4.), 0);
            assert_eq!(release(transform as *mut Object), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].offset, [24, 2]);
            let create_matrix: Create = std::mem::transmute(com_slot(device, 16));
            let mut matrix = 0;
            assert_eq!(create_matrix(owner, &mut matrix), 0);
            let matrix_object = &*(matrix as *const Object);
            let set: unsafe extern "win64" fn(&Object, *const [f32; 6]) -> i32 =
                std::mem::transmute(com_slot(matrix, 3));
            let element: unsafe extern "win64" fn(&Object, i32, i32, f32) -> i32 =
                std::mem::transmute(com_slot(matrix, 5));
            assert_eq!(set(matrix_object, &[1., 0., 0., 1., 1., 4.]), 0);
            assert_eq!(set_transform_object(root_object, matrix), 0);
            assert_eq!(element(matrix_object, 2, 0, -2.), 0);
            assert_eq!(element(matrix_object, 3, 0, 0.), E_INVALIDARG);
            assert_eq!(element(matrix_object, 0, 0, 2.), E_NOTIMPL);
            assert_eq!(release(matrix as *mut Object), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].offset, [10, 0]);
            assert_eq!(
                set_transform_matrix(root_object, &[1., 0., 0., 1., -2., 4.]),
                0
            );
            layers.clear();
            assert!(collect(
                &visual(owner, root).unwrap(),
                &mut layers,
                [0.; 2],
                &mut 10
            ));
            assert_eq!(layers, [CompositionLayer { source: 123, offset: [10, 0], clip: None, rounded_clips: Vec::new(), mode: CompositionMode::SourceOver, sample_offset: [0.0; 2], soft_border: None }]);
            let clip: unsafe extern "win64" fn(&Object, *const [f32; 4]) -> i32 =
                std::mem::transmute(com_slot(root, 14));
            let clear: unsafe extern "win64" fn(&Object, usize) -> i32 =
                std::mem::transmute(com_slot(root, 13));
            assert_eq!(clip(root_object, &[0., 0., 6., 6.]), 0);
            assert_eq!(clip(child_object, &[0., 0., 8., 8.]), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers.len(), 1);
            assert_eq!(layers[0].clip, Some([10, 4, 11, 8]));
            assert_eq!(clip(root_object, &[0., 0., 0., 0.]), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert!(layers.is_empty());
            assert_eq!(clear(root_object, 0), 0);
            assert_eq!(clear(child_object, 0), 0);
            let create_clip: Create = std::mem::transmute(com_slot(device, 24));
            let mut rectangle = 0;
            assert_eq!(create_clip(owner, &mut rectangle), 0);
            let rectangle_object = &*(rectangle as *const Object);
            let mut clip_interface = 0;
            assert_eq!(query(rectangle_object, &CLIP, &mut clip_interface), 0);
            assert_eq!(clip_interface, rectangle);
            assert_eq!(clear(root_object, clip_interface), 0);
            assert_eq!(release(clip_interface as *mut Object), 1);
            for (slot, edge) in [(4, 0.), (6, 0.), (8, 6.), (10, 6.)] {
                let set: unsafe extern "win64" fn(&Object, f32) -> i32 =
                    std::mem::transmute(com_slot(rectangle, slot));
                assert_eq!(set(rectangle_object, edge), 0);
            }
            for slot in [12, 14] {
                let set: unsafe extern "win64" fn(&Object, f32) -> i32 =
                    std::mem::transmute(com_slot(rectangle, slot));
                assert_eq!(set(rectangle_object, 4.), 0);
            }
            assert_eq!(release(rectangle as *mut Object), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers[0].clip, Some([5, 4, 11, 10]));
            let rounded = &layers[0].rounded_clips;
            assert_eq!(rounded.len(), 1);
            assert_eq!(rounded[0].radii[0], [3., 3.]);
            assert_eq!(rounded[0].horizontal_span(4), (6, 11));
            assert_eq!(rounded[0].horizontal_span(7), (5, 11));
            assert_eq!(clear(root_object, 0), 0);
            let mut grandchild = 0;
            assert_eq!(create_visual(owner, &mut grandchild), 0);
            let grandchild_object = &*(grandchild as *const Object);
            assert_eq!(set_content(grandchild_object, surface), 0);
            assert_eq!(super::set_x(grandchild_object, 2.), 0);
            assert_eq!(set_y(grandchild_object, 1.), 0);
            assert_eq!(add_visual(child_object, grandchild, 1, 0), 0);
            let set_parent: unsafe extern "win64" fn(&Object, usize) -> i32 =
                std::mem::transmute(com_slot(grandchild, 9));
            assert_eq!(set_parent(grandchild_object, root), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers.last().unwrap().offset, [7, 5]);
            assert_eq!(remove_visual(root_object, child), 0);
            layers.clear();
            assert!(collect(&visual(owner, child).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers.last().unwrap().offset, [7, -3]);
            assert_eq!(add_visual(root_object, child, 1, 0), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers.last().unwrap().offset, [7, 5]);
            assert_eq!(set_parent(grandchild_object, 0), 0);
            layers.clear();
            assert!(collect(&visual(owner, root).unwrap(), &mut layers, [0.; 2], &mut 10));
            assert_eq!(layers.last().unwrap().offset, [12, 1]);
            assert_eq!(commit(owner), 0);
            for object in [surface, grandchild, child, root, device] {
                assert_eq!(release(object as *mut Object), 0);
            }
        }
    }

    #[test]
    fn dcomp_commit_draws_retained_window_pixels() {
        if std::env::var_os("MEAD_TEST_REQUIRE_X11").is_none() {
            return;
        }
        struct Window(usize);
        impl Drop for Window {
            fn drop(&mut self) {
                crate::user32::DestroyWindow(self.0);
            }
        }
        unsafe {
            let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
            let title: Vec<u16> = "Mead composition test".encode_utf16().chain([0]).collect();
            let create = |x| {
                Window(crate::user32::CreateWindowExW(
                    0,
                    class.as_ptr(),
                    title.as_ptr(),
                    0x9000_0000,
                    x,
                    10,
                    64,
                    64,
                    0,
                    0,
                    0,
                    0,
                ))
            };
            let source = create(10);
            let target = create(100);
            std::thread::sleep(std::time::Duration::from_millis(150));
            let color = 0x00563412;
            assert!(linux_x11::present_guest_rgb(
                source.0,
                16,
                16,
                &[color; 256]
            ));
            let mut rendering = 0;
            let mut dxgi = 0;
            assert_eq!(
                super::super::d3d11::D3D11CreateDevice(
                    ptr::null(),
                    5,
                    0,
                    0x20,
                    ptr::null(),
                    0,
                    7,
                    &mut rendering,
                    ptr::null_mut(),
                    ptr::null_mut()
                ),
                0
            );
            let query: unsafe extern "win64" fn(usize, *const Guid, *mut usize) -> i32 =
                std::mem::transmute(com_slot(rendering, 0));
            let release_device: unsafe extern "win64" fn(usize) -> u32 =
                std::mem::transmute(com_slot(rendering, 2));
            assert_eq!(
                query(rendering, &super::super::d3d11::DXGI_DEVICE, &mut dxgi),
                0
            );
            let mut device = 0;
            assert_eq!(DCompositionCreateDevice(dxgi, &DEVICE, &mut device), 0);
            assert_eq!(release_device(dxgi), 2);
            assert_eq!(release_device(rendering), 1);
            let owner = &*(device as *const Object);
            let mut layer = 0;
            let mut content = 0;
            let mut output = 0;
            assert_eq!(create_visual(owner, &mut layer), 0);
            assert_eq!(window_surface(owner, source.0, &mut content), 0);
            assert_eq!(create_target(owner, target.0, 0, &mut output), 0);
            let layer_object = &*(layer as *const Object);
            assert_eq!(set_content(layer_object, content), 0);
            assert_eq!(set_x(layer_object, 6.), 0);
            assert_eq!(set_y(layer_object, 7.), 0);
            let mut transform = 0;
            assert_eq!(create_translate(owner, &mut transform), 0);
            assert_eq!(set_transform_object(layer_object, transform), 0);
            assert_eq!(translate_x(&*(transform as *const Object), 8.), 0);
            assert_eq!(translate_y(&*(transform as *const Object), 9.), 0);
            release(transform as *mut Object);
            assert_eq!(set_root(&*(output as *const Object), layer), 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(wait(owner), 0);
            let x11 = linux_x11::HostLibrary::load("libX11.so.6").unwrap();
            let get_image: unsafe extern "C" fn(
                usize,
                usize,
                i32,
                i32,
                u32,
                u32,
                usize,
                i32,
            ) -> usize = std::mem::transmute(x11.symbol("XGetImage").unwrap());
            let get_pixel: unsafe extern "C" fn(usize, i32, i32) -> usize =
                std::mem::transmute(x11.symbol("XGetPixel").unwrap());
            let destroy: unsafe extern "C" fn(usize) -> i32 =
                std::mem::transmute(x11.symbol("XDestroyImage").unwrap());
            let image = get_image(
                linux_x11::display_pointer().unwrap(),
                linux_x11::window_xid(target.0).unwrap(),
                0,
                0,
                24,
                24,
                usize::MAX,
                2,
            );
            assert_ne!(image, 0);
            let original_position = get_pixel(image, 8, 9);
            let copied = get_pixel(image, 15, 17);
            destroy(image);
            assert_ne!(original_position & 0xffffff, color as usize);
            assert_eq!(copied & 0xffffff, color as usize);
            assert_eq!(set_composite_mode(layer_object, 1), 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(wait(owner), 0);
            let image = get_image(
                linux_x11::display_pointer().unwrap(),
                linux_x11::window_xid(target.0).unwrap(),
                15, 17, 1, 1, usize::MAX, 2,
            );
            assert_ne!(image, 0);
            let inverted = get_pixel(image, 0, 0);
            destroy(image);
            assert_eq!(inverted & 0xffffff, (color as usize) ^ 0xffffff);
            let mut overlay = 0;
            assert_eq!(create_visual(owner, &mut overlay), 0);
            let overlay_object = &*(overlay as *const Object);
            assert_eq!(set_content(overlay_object, content), 0);
            assert_eq!(set_composite_mode(overlay_object, 2), 0);
            assert_eq!(add_visual(layer_object, overlay, 1, 0), 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(wait(owner), 0);
            let image = get_image(
                linux_x11::display_pointer().unwrap(),
                linux_x11::window_xid(target.0).unwrap(),
                15, 17, 1, 1, usize::MAX, 2,
            );
            assert_ne!(image, 0);
            let blended = get_pixel(image, 0, 0);
            destroy(image);
            assert_eq!(blended & 0xffffff, 0x005397db);

            assert_eq!(remove_visual(layer_object, overlay), 0);
            let stripes: Vec<u32> = (0..256).map(|index| {
                if index % 2 == 0 { 0x00ff0000 } else { 0x000000ff }
            }).collect();
            assert!(linux_x11::present_guest_rgb(source.0, 16, 16, &stripes));
            assert_eq!(set_composite_mode(layer_object, 0), 0);
            assert_eq!(set_x(layer_object, 6.25), 0);
            let interpolation: unsafe extern "win64" fn(&Object, u32) -> i32 =
                std::mem::transmute(com_slot(layer, 11));
            assert_eq!(interpolation(layer_object, 1), 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(wait(owner), 0);
            let image = get_image(
                linux_x11::display_pointer().unwrap(),
                linux_x11::window_xid(target.0).unwrap(),
                15, 17, 1, 1, usize::MAX, 2,
            );
            assert_ne!(image, 0);
            let filtered = get_pixel(image, 0, 0);
            destroy(image);
            assert_eq!(filtered & 0xffffff, 0x004000bf);
            let border: unsafe extern "win64" fn(&Object, u32) -> i32 =
                std::mem::transmute(com_slot(layer, 12));
            assert_eq!(border(layer_object, 0), 0);
            assert_eq!(set_clip_rect(layer_object, &[0.25, 0.0, 16.0, 16.0]), 0);
            assert_eq!(commit(owner), 0);
            assert_eq!(wait(owner), 0);
            let image = get_image(
                linux_x11::display_pointer().unwrap(),
                linux_x11::window_xid(target.0).unwrap(),
                14, 17, 1, 1, usize::MAX, 2,
            );
            assert_ne!(image, 0);
            let edge = get_pixel(image, 0, 0);
            destroy(image);
            assert_eq!(edge & 0xffffff, 0x00800000);
            for object in [overlay, output, content, layer, device] {
                release(object as *mut Object);
            }
        }
    }
}
