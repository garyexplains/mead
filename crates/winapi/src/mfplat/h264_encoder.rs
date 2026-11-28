//! Host FFmpeg 7.x H.264 encoding for the Media Foundation MP4 writer.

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

pub(super) struct Encoder {
    api: &'static Api,
    context: Context,
    frame: *mut Frame,
    packet: *mut Packet,
    width: usize,
    height: usize,
    next_pts: i64,
}

// The writer locks all access to the encoder. FFmpeg objects can be moved
// between threads, but each context must be used and freed serially.
unsafe impl Send for Encoder {}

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
        let mut owned = Self {
            api,
            context: unsafe { (api.alloc)(encoder) },
            frame: ptr::null_mut(),
            packet: ptr::null_mut(),
            width: width.into(),
            height: height.into(),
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
        Ok(owned)
    }

    pub(super) fn encode(&mut self, planes: [&[u8]; 3]) -> Result<Vec<u8>, i32> {
        let widths = [self.width, self.width / 2, self.width / 2];
        let heights = [self.height, self.height / 2, self.height / 2];
        for i in 0..3 {
            if planes[i].len() != widths[i] * heights[i] {
                return Err(super::INVALID);
            }
        }
        let pts = self.next_pts;
        self.next_pts = pts.checked_add(1).ok_or(ENCODE_FAILED)?;
        unsafe {
            if (self.api.writable)(self.frame) < 0 {
                return Err(ENCODE_FAILED);
            }
            let frame = &mut *self.frame;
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
            if (self.api.send)(self.context, self.frame) < 0
                || (self.api.receive)(self.context, self.packet) < 0
            {
                return Err(ENCODE_FAILED);
            }
            let packet = &*self.packet;
            let result = if packet.pts != pts
                || packet.dts != pts
                || packet.size <= 0
                || packet.data.is_null()
            {
                Err(ENCODE_FAILED)
            } else {
                Ok(std::slice::from_raw_parts(packet.data, packet.size as usize).to_vec())
            };
            (self.api.unref)(self.packet);
            result
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe {
            (self.api.free_packet)(&mut self.packet);
            (self.api.free_frame)(&mut self.frame);
            (self.api.free)(&mut self.context);
        }
    }
}
