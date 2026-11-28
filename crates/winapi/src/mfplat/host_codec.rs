//! Host FFmpeg 7.x audio and video encoding for the Media Foundation MP4 writer.

use mead_host::linux_x11::HostLibrary;
use std::{
    ffi::{c_char, c_void},
    ptr,
    sync::OnceLock,
};

const UNAVAILABLE: i32 = 0xc00d5212u32 as i32; // MF_E_TOPO_CODEC_NOT_FOUND
const ENCODE_FAILED: i32 = 0x80004005u32 as i32;
const OUT_OF_MEMORY: i32 = 0x8007000eu32 as i32;
type Context = *mut c_void;

// Public ABI prefixes from libavutil 59 and libavcodec 61. The libraries
// allocate and own the complete objects, including fields after these prefixes.
#[repr(C)]
struct Frame {
    data: [*mut u8; 8],
    stride: [i32; 8],
    extended: *mut *mut u8,
    width: i32,
    height: i32,
    samples: i32,
    format: i32,
    key_frame: i32,
    picture_type: i32,
    sample_aspect_ratio: [i32; 2],
    pts: i64,
    packet_dts: i64,
    time_base: [i32; 2],
    quality: i32,
    opaque: *mut c_void,
    picture_flags: [i32; 4],
    sample_rate: i32,
    buffers: [*mut c_void; 8],
    extended_buffers: *mut *mut c_void,
    extended_count: i32,
    side_data: *mut *mut c_void,
    side_count: i32,
    flags: i32,
    color: [i32; 5],
    best_effort_timestamp: i64,
    packet_position: i64,
    metadata: *mut c_void,
    decode_errors: i32,
    packet_size: i32,
    hardware_frames: *mut c_void,
    opaque_reference: *mut c_void,
    crop: [usize; 4],
    private_reference: *mut c_void,
    channel_layout: ChannelLayout,
}

#[repr(C)]
struct ChannelLayout {
    order: i32,
    channels: i32,
    mask: u64,
    opaque: *mut c_void,
}

#[repr(C)]
struct Parameters {
    media_type: i32,
    codec_id: i32,
    codec_tag: u32,
    extra_data: *mut u8,
    extra_size: i32,
    side_data: *mut c_void,
    side_count: i32,
    format: i32,
    bit_rate: i64,
    coded_bits: i32,
    raw_bits: i32,
    profile: i32,
    level: i32,
    width: i32,
    height: i32,
    aspect: [i32; 2],
    frame_rate: [i32; 2],
    field_order: i32,
    color: [i32; 5],
    video_delay: i32,
    channel_layout: ChannelLayout,
    sample_rate: i32,
}

#[repr(C)]
struct Packet {
    buffer: *mut c_void,
    pts: i64,
    dts: i64,
    data: *const u8,
    size: i32,
}

struct Api {
    alloc_parameters: unsafe extern "C" fn() -> *mut Parameters,
    free_parameters: unsafe extern "C" fn(*mut *mut Parameters),
    from_context: unsafe extern "C" fn(*mut Parameters, Context) -> i32,
    to_context: unsafe extern "C" fn(Context, *const Parameters) -> i32,
    default_layout: unsafe extern "C" fn(*mut ChannelLayout, i32),
    encoder: unsafe extern "C" fn(*const c_char) -> *const c_void,
    alloc: unsafe extern "C" fn(*const c_void) -> Context,
    free: unsafe extern "C" fn(*mut Context),
    set: unsafe extern "C" fn(Context, *const c_char, *const c_char, i32) -> i32,
    open: unsafe extern "C" fn(Context, *const c_void, *mut c_void) -> i32,
    alloc_frame: unsafe extern "C" fn() -> *mut Frame,
    free_frame: unsafe extern "C" fn(*mut *mut Frame),
    frame_buffer: unsafe extern "C" fn(*mut Frame, i32) -> i32,
    writable: unsafe extern "C" fn(*mut Frame) -> i32,
    alloc_packet: unsafe extern "C" fn() -> *mut Packet,
    free_packet: unsafe extern "C" fn(*mut *mut Packet),
    unref: unsafe extern "C" fn(*mut Packet),
    send: unsafe extern "C" fn(Context, *const Frame) -> i32,
    receive: unsafe extern "C" fn(Context, *mut Packet) -> i32,
}

impl Api {
    fn get() -> Option<&'static Self> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            let codec = HostLibrary::load("libavcodec.so.61")?;
            let util = HostLibrary::load("libavutil.so.59")?;
            macro_rules! load {
                ($library:ident, $symbol:literal) => {
                    unsafe { std::mem::transmute($library.symbol($symbol)?) }
                };
            }
            Some(Api {
                alloc_parameters: load!(codec, "avcodec_parameters_alloc"),
                free_parameters: load!(codec, "avcodec_parameters_free"),
                from_context: load!(codec, "avcodec_parameters_from_context"),
                to_context: load!(codec, "avcodec_parameters_to_context"),
                default_layout: load!(util, "av_channel_layout_default"),
                encoder: load!(codec, "avcodec_find_encoder_by_name"),
                alloc: load!(codec, "avcodec_alloc_context3"),
                free: load!(codec, "avcodec_free_context"),
                set: load!(util, "av_opt_set"),
                open: load!(codec, "avcodec_open2"),
                alloc_frame: load!(util, "av_frame_alloc"),
                free_frame: load!(util, "av_frame_free"),
                frame_buffer: load!(util, "av_frame_get_buffer"),
                writable: load!(util, "av_frame_make_writable"),
                alloc_packet: load!(codec, "av_packet_alloc"),
                free_packet: load!(codec, "av_packet_free"),
                unref: load!(codec, "av_packet_unref"),
                send: load!(codec, "avcodec_send_frame"),
                receive: load!(codec, "avcodec_receive_packet"),
            })
        })
        .as_ref()
    }
}

struct Codec {
    api: &'static Api,
    context: Context,
    frame: *mut Frame,
    packet: *mut Packet,
    next_pts: i64,
}

// The writer locks all access to the encoder. FFmpeg objects can be moved
// between threads, but each context must be used and freed serially.
unsafe impl Send for Codec {}

pub(super) struct Encoder {
    codec: Codec,
    width: usize,
    height: usize,
}

impl Encoder {
    pub(super) fn new(
        width: u16,
        height: u16,
        rate: (u32, u32),
        bitrate: Option<u32>,
    ) -> Result<Self, i32> {
        if width % 2 != 0 || height % 2 != 0 || width > 8192 || height > 8192 {
            return Err(super::INVALID);
        }
        let api = Api::get().ok_or(UNAVAILABLE)?;
        let encoder = unsafe { (api.encoder)(c"libx264".as_ptr()) };
        if encoder.is_null() {
            return Err(UNAVAILABLE);
        }
        let mut owned = Codec {
            api,
            context: unsafe { (api.alloc)(encoder) },
            frame: ptr::null_mut(),
            packet: ptr::null_mut(),
            next_pts: 0,
        };
        if owned.context.is_null() {
            return Err(OUT_OF_MEMORY);
        }
        let size = std::ffi::CString::new(format!("{width}x{height}")).unwrap();
        let time = std::ffi::CString::new(format!("{}/{}", rate.1, rate.0)).unwrap();
        let bitrate = bitrate.map(|value| std::ffi::CString::new(value.to_string()).unwrap());
        let options = [
            (c"video_size", size.as_c_str()),
            (c"pixel_format", c"yuv420p"),
            (c"time_base", time.as_c_str()),
            (c"preset", c"ultrafast"),
            (c"tune", c"zerolatency"),
            (c"x264-params", c"bframes=0:repeat-headers=1:annexb=1"),
        ];
        for (key, value) in options
            .into_iter()
            .chain(bitrate.as_deref().map(|value| (c"b", value)))
        {
            if unsafe { (api.set)(owned.context, key.as_ptr(), value.as_ptr(), 1) } < 0 {
                return Err(ENCODE_FAILED);
            }
        }
        if unsafe { (api.open)(owned.context, encoder, ptr::null_mut()) } < 0 {
            return Err(ENCODE_FAILED);
        }
        owned.frame = unsafe { (api.alloc_frame)() };
        owned.packet = unsafe { (api.alloc_packet)() };
        if owned.frame.is_null() || owned.packet.is_null() {
            return Err(OUT_OF_MEMORY);
        }
        unsafe {
            (*owned.frame).width = i32::from(width);
            (*owned.frame).height = i32::from(height);
            (*owned.frame).format = 0; // AV_PIX_FMT_YUV420P
            if (api.frame_buffer)(owned.frame, 32) < 0 {
                return Err(OUT_OF_MEMORY);
            }
        }
        Ok(Self {
            codec: owned,
            width: width.into(),
            height: height.into(),
        })
    }

    pub(super) fn encode(&mut self, planes: [&[u8]; 3]) -> Result<Vec<u8>, i32> {
        let widths = [self.width, self.width / 2, self.width / 2];
        let heights = [self.height, self.height / 2, self.height / 2];
        for i in 0..3 {
            if planes[i].len() != widths[i] * heights[i] {
                return Err(super::INVALID);
            }
        }
        let encoder = &mut self.codec;
        let pts = encoder.next_pts;
        encoder.next_pts = pts.checked_add(1).ok_or(ENCODE_FAILED)?;
        unsafe {
            if (encoder.api.writable)(encoder.frame) < 0 {
                return Err(ENCODE_FAILED);
            }
            let frame = &mut *encoder.frame;
            for (index, plane) in planes.into_iter().enumerate() {
                let stride = frame.stride[index] as usize;
                for (row, bytes) in plane.chunks_exact(widths[index]).enumerate() {
                    ptr::copy_nonoverlapping(
                        bytes.as_ptr(),
                        frame.data[index].add(row * stride),
                        bytes.len(),
                    );
                }
            }
            frame.pts = pts;
            // libx264's zerolatency mode produces exactly one packet per input frame.
            if (encoder.api.send)(encoder.context, encoder.frame) < 0
                || (encoder.api.receive)(encoder.context, encoder.packet) < 0
            {
                return Err(ENCODE_FAILED);
            }
            let packet = &*encoder.packet;
            let result = if packet.pts != pts
                || packet.dts != pts
                || packet.size <= 0
                || packet.data.is_null()
            {
                Err(ENCODE_FAILED)
            } else {
                Ok(std::slice::from_raw_parts(packet.data, packet.size as usize).to_vec())
            };
            (encoder.api.unref)(encoder.packet);
            result
        }
    }
}

impl Drop for Codec {
    fn drop(&mut self) {
        unsafe {
            (self.api.free_packet)(&mut self.packet);
            (self.api.free_frame)(&mut self.frame);
            (self.api.free)(&mut self.context);
        }
    }
}

pub(super) const AAC_FRAME: usize = 1024;

pub(super) struct AacEncoder {
    owned: Codec,
    channels: usize,
}

impl AacEncoder {
    pub(super) fn new(channels: u16, rate: u32, bitrate: u32) -> Result<Self, i32> {
        let api = Api::get().ok_or(UNAVAILABLE)?;
        let codec = unsafe { (api.encoder)(c"aac".as_ptr()) };
        if codec.is_null() {
            return Err(UNAVAILABLE);
        }
        let mut owned = Codec {
            api,
            context: unsafe { (api.alloc)(codec) },
            frame: ptr::null_mut(),
            packet: ptr::null_mut(),
            next_pts: 0,
        };
        if owned.context.is_null() {
            return Err(OUT_OF_MEMORY);
        }
        let time_base = std::ffi::CString::new(format!("1/{rate}")).unwrap();
        unsafe {
            let mut params = (api.alloc_parameters)();
            if params.is_null() {
                return Err(OUT_OF_MEMORY);
            }
            let result = if (api.from_context)(params, owned.context) < 0 {
                ENCODE_FAILED
            } else {
                (*params).format = 8; // AV_SAMPLE_FMT_FLTP
                (*params).sample_rate = rate as i32;
                (*params).bit_rate = i64::from(bitrate);
                (*params).profile = 1; // AV_PROFILE_AAC_LOW
                (api.default_layout)(&mut (*params).channel_layout, i32::from(channels));
                (api.to_context)(owned.context, params)
            };
            (api.free_parameters)(&mut params);
            if result < 0
                || (api.set)(owned.context, c"time_base".as_ptr(), time_base.as_ptr(), 0) < 0
                || (api.open)(owned.context, codec, ptr::null_mut()) < 0
            {
                return Err(ENCODE_FAILED);
            }
            owned.frame = (api.alloc_frame)();
            owned.packet = (api.alloc_packet)();
            if owned.frame.is_null() || owned.packet.is_null() {
                return Err(OUT_OF_MEMORY);
            }
            (*owned.frame).samples = AAC_FRAME as i32;
            (*owned.frame).format = 8;
            (*owned.frame).sample_rate = rate as i32;
            (api.default_layout)(&mut (*owned.frame).channel_layout, i32::from(channels));
            if (api.frame_buffer)(owned.frame, 0) < 0 {
                return Err(OUT_OF_MEMORY);
            }
        }
        Ok(Self {
            owned,
            channels: usize::from(channels),
        })
    }

    pub(super) fn encode(&mut self, interleaved: &[f32]) -> Result<Vec<(i64, Vec<u8>)>, i32> {
        if interleaved.len() != AAC_FRAME * self.channels {
            return Err(super::INVALID);
        }
        let encoder = &mut self.owned;
        unsafe {
            if (encoder.api.writable)(encoder.frame) < 0 {
                return Err(ENCODE_FAILED);
            }
            let frame = &mut *encoder.frame;
            for channel in 0..self.channels {
                let output =
                    std::slice::from_raw_parts_mut(frame.data[channel].cast::<f32>(), AAC_FRAME);
                for (out, sample) in output
                    .iter_mut()
                    .zip(interleaved[channel..].iter().step_by(self.channels))
                {
                    *out = *sample;
                }
            }
            frame.pts = encoder.next_pts;
            encoder.next_pts = encoder
                .next_pts
                .checked_add(AAC_FRAME as i64)
                .ok_or(ENCODE_FAILED)?;
            if (encoder.api.send)(encoder.context, encoder.frame) < 0 {
                return Err(ENCODE_FAILED);
            }
        }
        self.receive()
    }

    pub(super) fn finish(&mut self) -> Result<Vec<(i64, Vec<u8>)>, i32> {
        let encoder = &mut self.owned;
        if unsafe { (encoder.api.send)(encoder.context, ptr::null()) } < 0 {
            return Err(ENCODE_FAILED);
        }
        self.receive()
    }

    fn receive(&mut self) -> Result<Vec<(i64, Vec<u8>)>, i32> {
        let encoder = &mut self.owned;
        let mut packets = Vec::new();
        unsafe {
            loop {
                match (encoder.api.receive)(encoder.context, encoder.packet) {
                    -11 | -541478725 => return Ok(packets), // EAGAIN or AVERROR_EOF.
                    error if error < 0 => return Err(ENCODE_FAILED),
                    _ => (),
                }
                let packet = &*encoder.packet;
                if packet.size <= 0 || packet.data.is_null() || packet.pts != packet.dts {
                    (encoder.api.unref)(encoder.packet);
                    return Err(ENCODE_FAILED);
                }
                packets.push((
                    packet.pts,
                    std::slice::from_raw_parts(packet.data, packet.size as usize).to_vec(),
                ));
                (encoder.api.unref)(encoder.packet);
            }
        }
    }
}
