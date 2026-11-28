//! Fragmented MP4 output for an already encoded H.264 stream.

use super::{
    host_codec::{AacEncoder, Encoder, AAC_FRAME},
    renderer::{self, attribute, BAD_TYPE, MAJOR, SUBTYPE},
    sink_writer::{argument, call, status},
    video_renderer,
    wave_writer::Output,
    INVALID,
};

use std::collections::VecDeque;

const AUDIO: u128 = 0x719b3800aa0000800010000064756161;
const AAC: u128 = 0x719b3800aa0000800010000000001610;
const CHANNELS: u128 = 0x6a699be2a9adde894c5b645e37e48bf5;
const SAMPLE_RATE: u128 = 0xba9d8df634c58a9e4c3102905faeeae7;
const USER_DATA: u128 = 0x9de06fb6352551bd40a44c3bb6bc765f;
const PAYLOAD_TYPE: u128 = 0x8871e1b9a372f0944d1c7434bfbabe79;
const INVALID_STREAM: i32 = 0xc00d36b3u32 as i32;
const NOT_ACCEPTING: i32 = 0xc00d36b5u32 as i32;
const VIDEO: u128 = 0x719b3800aa0000800010000073646976;
const H264: u128 = 0x719b3800aa0000800010000034363248;
const FRAME_SIZE: u128 = 0x7da34908037234b84012d6b21652c33d;
const CONFIG: u128 = 0xb31cc26a6dee16924c9e3ad03c036de7;
const DECODE_TIME: u128 = 0x6e8ec097bd94fcbe486109e273a954d4;
const FRAME_RATE: u128 = 0xb07b6c15e5fe32b14e443d2cc459a2e8;
const BITRATE: u128 = 0x2e106c78f6cb0dbd4d9efb0d20332624;
const TIMESCALE: u32 = 10_000_000;
const NO_ATTRIBUTE: i32 = 0xc00d36e6u32 as i32;

#[derive(PartialEq, Eq)]
struct Format {
    width: u16,
    height: u16,
    configuration: Vec<u8>,
    rate: (u32, u32),
    bitrate: Option<u32>,
}

fn blob(media: usize, key: &u128) -> Result<Vec<u8>, i32> {
    let length = attribute::<u32>(media, 14, key)?;
    if length == 0 || length > 65_536 {
        return Err(BAD_TYPE);
    }
    let mut data = vec![0; length as usize];
    let table = unsafe { *(media as *const *const usize) };
    let get: unsafe extern "win64" fn(usize, *const u128, *mut u8, u32, *mut u32) -> i32 =
        unsafe { std::mem::transmute(table.add(15).read()) };
    let mut read = 0;
    status(unsafe { get(media, key, data.as_mut_ptr(), length, &mut read) })?;
    if read != length {
        return Err(BAD_TYPE);
    }
    Ok(data)
}

impl Format {
    fn read(media: usize) -> Result<Self, i32> {
        if attribute::<u128>(media, 10, &MAJOR)? != VIDEO
            || attribute::<u128>(media, 10, &SUBTYPE)? != H264
        {
            return Err(BAD_TYPE);
        }
        let size = attribute::<u64>(media, 8, &FRAME_SIZE)?;
        let width = u16::try_from(size >> 32).map_err(|_| BAD_TYPE)?;
        let height = u16::try_from(size as u32).map_err(|_| BAD_TYPE)?;
        if width == 0 || height == 0 {
            return Err(BAD_TYPE);
        }
        let configuration = match blob(media, &CONFIG) {
            Ok(header) => configuration(&header)?,
            Err(NO_ATTRIBUTE) => Vec::new(),
            Err(error) => return Err(error),
        };
        let rate = match attribute::<u64>(media, 8, &FRAME_RATE) {
            Ok(rate) => ((rate >> 32) as u32, rate as u32),
            Err(NO_ATTRIBUTE) => (30, 1),
            Err(error) => return Err(error),
        };
        if rate.0 == 0 || rate.1 == 0 || u64::from(rate.0) > 1000 * u64::from(rate.1) {
            return Err(BAD_TYPE);
        }
        let bitrate = attribute::<u32>(media, 7, &BITRATE)
            .ok()
            .filter(|&value| value != 0);
        Ok(Self {
            width,
            height,
            configuration,
            rate,
            bitrate,
        })
    }
}

fn start_code(bytes: &[u8]) -> Option<(usize, usize)> {
    bytes
        .windows(3)
        .position(|bytes| bytes == [0, 0, 1])
        .map(|i| {
            if i > 0 && bytes[i - 1] == 0 {
                (i - 1, 4)
            } else {
                (i, 3)
            }
        })
}

fn annex_b(mut bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let (offset, prefix) = start_code(bytes)?;
    if bytes[..offset].iter().any(|&byte| byte != 0) {
        return None;
    }
    bytes = &bytes[offset + prefix..];
    let mut units = Vec::new();
    loop {
        let (end, next) = start_code(bytes).map_or((bytes.len(), None), |(end, length)| {
            (end, Some(end + length))
        });
        let mut unit = &bytes[..end];
        while unit.last() == Some(&0) {
            unit = &unit[..unit.len() - 1];
        }
        if unit.is_empty() {
            return None;
        }
        units.push(unit);
        let Some(next) = next else {
            return Some(units);
        };
        bytes = &bytes[next..];
    }
}

fn configuration_sets(bytes: &[u8]) -> Result<Vec<&[u8]>, i32> {
    if bytes.len() < 7 || bytes[0] != 1 || bytes[4] & 3 != 3 || bytes[5] & 31 == 0 {
        return Err(BAD_TYPE);
    }
    let mut rest = &bytes[6..];
    let mut sets = Vec::new();
    for (count, kind) in [(bytes[5] & 31, 7), (0, 8)] {
        let count = if kind == 8 {
            let (&count, tail) = rest.split_first().ok_or(BAD_TYPE)?;
            rest = tail;
            if count == 0 {
                return Err(BAD_TYPE);
            }
            count
        } else {
            count
        };
        for _ in 0..count {
            let length = rest.get(..2).ok_or(BAD_TYPE)?;
            let length = u16::from_be_bytes([length[0], length[1]]) as usize;
            let unit = rest.get(2..2 + length).ok_or(BAD_TYPE)?;
            if unit.first().map(|byte| byte & 31) != Some(kind) {
                return Err(BAD_TYPE);
            }
            sets.push(unit);
            rest = &rest[2 + length..];
        }
    }
    Ok(sets)
}

fn configuration(bytes: &[u8]) -> Result<Vec<u8>, i32> {
    if bytes.first() == Some(&1) {
        configuration_sets(bytes)?;
        return Ok(bytes.to_vec());
    }
    let units = annex_b(bytes).ok_or(BAD_TYPE)?;
    let sps = units
        .iter()
        .copied()
        .filter(|unit| unit[0] & 31 == 7)
        .collect::<Vec<_>>();
    let pps = units
        .iter()
        .copied()
        .filter(|unit| unit[0] & 31 == 8)
        .collect::<Vec<_>>();
    let profile = sps
        .first()
        .and_then(|unit| unit.get(1..4))
        .ok_or(BAD_TYPE)?;
    if sps.len() > 31 || pps.is_empty() || pps.len() > 255 {
        return Err(BAD_TYPE);
    }
    let mut configuration = vec![
        1,
        profile[0],
        profile[1],
        profile[2],
        0xff,
        0xe0 | sps.len() as u8,
    ];
    for (sets, write_count) in [(sps, false), (pps, true)] {
        if write_count {
            configuration.push(sets.len() as u8);
        }
        for unit in sets {
            let length = u16::try_from(unit.len()).map_err(|_| BAD_TYPE)?;
            configuration.extend(length.to_be_bytes());
            configuration.extend(unit);
        }
    }
    Ok(configuration)
}

fn avcc_units(mut bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut units = Vec::new();
    while !bytes.is_empty() {
        let length = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
        let unit = bytes.get(4..)?.get(..length)?;
        let header = *unit.first()?;
        if header & 0x80 != 0 || !(1..=23).contains(&(header & 31)) {
            return None;
        }
        units.push(unit);
        bytes = &bytes[4 + length..];
    }
    Some(units)
}

fn packet(bytes: &[u8], configuration: &[u8]) -> Result<(Vec<u8>, bool), i32> {
    // A 256–511 byte NAL length can begin with the three-byte Annex B start code.
    let units = avcc_units(bytes)
        .or_else(|| annex_b(bytes))
        .ok_or(BAD_TYPE)?;
    let mut data = Vec::new();
    let mut idr = false;
    let mut picture = false;
    let parameter_sets = configuration_sets(configuration)?;
    for unit in units {
        let kind = unit[0] & 31;
        if unit[0] & 0x80 != 0 || !(1..=23).contains(&kind) {
            return Err(BAD_TYPE);
        }
        if matches!(kind, 7 | 8) {
            // avc1 carries parameter sets in avcC. A changed set needs a new description.
            if !parameter_sets.contains(&unit) {
                return Err(BAD_TYPE);
            }
            continue;
        }
        idr |= kind == 5;
        picture |= (1..=5).contains(&kind);
        data.extend((unit.len() as u32).to_be_bytes());
        data.extend(unit);
    }
    if picture {
        Ok((data, idr))
    } else {
        Err(BAD_TYPE)
    }
}

#[derive(PartialEq, Eq)]
struct AudioFormat {
    channels: u16,
    rate: u32,
    configuration: [u8; 2],
}

impl AudioFormat {
    fn read(media: usize) -> Result<Self, i32> {
        if attribute::<u128>(media, 10, &MAJOR)? != AUDIO
            || attribute::<u128>(media, 10, &SUBTYPE)? != AAC
        {
            return Err(BAD_TYPE);
        }
        match attribute::<u32>(media, 7, &PAYLOAD_TYPE) {
            Ok(0) | Err(NO_ATTRIBUTE) => (),
            Ok(_) => return Err(BAD_TYPE),
            Err(error) => return Err(error),
        }
        let rate = attribute::<u32>(media, 7, &SAMPLE_RATE)?;
        let channels = attribute::<u32>(media, 7, &CHANNELS)?;
        if !(1..=2).contains(&channels) || rate > u32::from(u16::MAX) {
            return Err(BAD_TYPE);
        }
        let frequency = [
            96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
            8_000, 7_350,
        ]
        .iter()
        .position(|&value| value == rate)
        .ok_or(BAD_TYPE)? as u16;
        let configuration = ((2 << 11) | (frequency << 7) | ((channels as u16) << 3)).to_be_bytes();
        match blob(media, &USER_DATA) {
            Ok(data) if data.starts_with(&configuration) => (),
            // HEAACWAVEINFO's extra fields precede AudioSpecificConfig.
            Ok(data)
                if data.starts_with(&[0, 0])
                    && data
                        .get(12..)
                        .is_some_and(|value| value.starts_with(&configuration)) =>
            {
                ()
            }
            Err(NO_ATTRIBUTE) => (),
            Ok(_) => return Err(BAD_TYPE),
            Err(error) => return Err(error),
        }
        Ok(Self {
            channels: channels as u16,
            rate,
            configuration,
        })
    }
}

struct RawAudio {
    input: renderer::Format,
    encoder: Option<AacEncoder>,
    pending: VecDeque<f32>,
    start: Option<u64>,
    frames: u64,
}

impl RawAudio {
    fn push(&mut self, timestamp: u64, data: &[u8]) -> Result<Vec<EncodedSample>, i32> {
        let (tag, channels, rate, bits) = self.input.wave_fields();
        let channels = usize::from(channels);
        let frame_bytes = self.input.frame_bytes();
        if data.is_empty() || data.len() % frame_bytes != 0 {
            return Err(BAD_TYPE);
        }
        let start = self.start.unwrap_or(timestamp);
        let expected = start.checked_add(self.frames).ok_or(INVALID)?;
        if timestamp.saturating_add(1) < expected {
            return Err(INVALID);
        }
        let missing = timestamp.saturating_sub(expected);
        let gap = if missing <= 1 { 0 } else { missing };
        if gap > u64::from(rate) {
            return Err(INVALID);
        }
        let frames = self
            .frames
            .checked_add(gap)
            .and_then(|frames| frames.checked_add((data.len() / frame_bytes) as u64))
            .ok_or(INVALID)?;
        if start.checked_add(frames).is_none() {
            return Err(INVALID);
        }
        self.start = Some(start);
        self.frames = frames;
        self.pending
            .extend(std::iter::repeat_n(0.0, gap as usize * channels));
        for value in data.chunks_exact(usize::from(bits / 8)) {
            self.pending.push_back(pcm_value(tag, value));
        }
        let mut frames = Vec::new();
        let encoder = self.encoder.as_mut().ok_or(INVALID)?;
        let size = AAC_FRAME * channels;
        while self.pending.len() >= size {
            let samples: Vec<_> = self.pending.drain(..size).collect();
            frames.extend(encoder.encode(&samples)?);
        }
        self.packets(frames)
    }

    fn finish(&mut self) -> Result<Vec<EncodedSample>, i32> {
        if self.start.is_none() {
            return Ok(Vec::new());
        }
        let (_, channels, _, _) = self.input.wave_fields();
        let encoder = self.encoder.as_mut().ok_or(INVALID)?;
        let mut frames = Vec::new();
        if !self.pending.is_empty() {
            let mut samples = std::mem::take(&mut self.pending)
                .into_iter()
                .collect::<Vec<_>>();
            samples.resize(AAC_FRAME * usize::from(channels), 0.0);
            frames.extend(encoder.encode(&samples)?);
        }
        frames.extend(encoder.finish()?);
        self.packets(frames)
    }

    fn packets(&self, frames: Vec<(i64, Vec<u8>)>) -> Result<Vec<EncodedSample>, i32> {
        let mut output = Vec::new();
        let start = self.start.ok_or(INVALID)?;
        for (timestamp, data) in frames {
            // FFmpeg emits a leading priming packet before the first input timestamp.
            let Ok(timestamp) = u64::try_from(timestamp) else {
                continue;
            };
            if timestamp >= self.frames {
                continue;
            }
            output.push(EncodedSample {
                time: start.checked_add(timestamp).ok_or(INVALID)?,
                duration: (self.frames - timestamp).min(AAC_FRAME as u64) as u32,
                offset: 0,
                key: true,
                data,
            });
        }
        Ok(output)
    }
}

fn pcm_value(tag: u16, value: &[u8]) -> f32 {
    match value {
        [a] => (f32::from(*a) - 128.0) / 128.0,
        [a, b] => f32::from(i16::from_le_bytes([*a, *b])) / 32768.0,
        [a, b, c] => i32::from_le_bytes([0, *a, *b, *c]) as f32 / 2147483648.0,
        [a, b, c, d] if tag == 3 => {
            let sample = f32::from_le_bytes([*a, *b, *c, *d]);
            if sample.is_finite() {
                sample.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        }
        [a, b, c, d] => i32::from_le_bytes([*a, *b, *c, *d]) as f32 / 2147483648.0,
        _ => unreachable!("audio input formats are validated before encoding"),
    }
}

#[derive(Clone, Copy)]
enum Track {
    Video = 1,
    Audio = 2,
}

struct EncodedSample {
    time: u64,
    duration: u32,
    offset: i32,
    key: bool,
    data: Vec<u8>,
}

pub(super) struct Writer {
    output: Output,
    format: Option<Format>,
    audio: Option<AudioFormat>,
    raw_audio: Option<RawAudio>,
    streams: Vec<Track>,
    initialized: bool,
    audio_end: u64,
    early_audio: VecDeque<EncodedSample>,
    early_bytes: usize,
    raw_input: Option<video_renderer::Format>,
    encoder: Option<Encoder>,
    pending: Option<EncodedSample>,
    origin: Option<i64>,
    decode_end: u64,
    sequence: u32,
    failure: Option<i32>,
}

impl Writer {
    pub(super) fn new(output: Output) -> Self {
        Self {
            output,
            format: None,
            audio: None,
            raw_audio: None,
            streams: Vec::new(),
            initialized: false,
            audio_end: 0,
            early_audio: VecDeque::new(),
            early_bytes: 0,
            raw_input: None,
            encoder: None,
            pending: None,
            origin: None,
            decode_end: 0,
            sequence: 1,
            failure: None,
        }
    }

    pub(super) fn add(&mut self, media: usize) -> Result<(), i32> {
        let track = match attribute::<u128>(media, 10, &MAJOR)? {
            VIDEO if self.format.is_none() => {
                self.format = Some(Format::read(media)?);
                Track::Video
            }
            AUDIO if self.audio.is_none() => {
                self.audio = Some(AudioFormat::read(media)?);
                Track::Audio
            }
            _ => return Err(BAD_TYPE),
        };
        self.streams.push(track);
        Ok(())
    }

    pub(super) fn accept(&mut self, index: usize, media: usize) -> Result<(), i32> {
        match self.streams.get(index).ok_or(INVALID_STREAM)? {
            Track::Audio => {
                let output = self.audio.as_ref().ok_or(INVALID)?;
                if attribute::<u128>(media, 10, &SUBTYPE)? == AAC {
                    if *output != AudioFormat::read(media)? {
                        return Err(BAD_TYPE);
                    }
                    self.raw_audio = None;
                } else {
                    let input = renderer::Format::read(media)?;
                    let (_, channels, rate, _) = input.wave_fields();
                    if channels != output.channels || rate != output.rate {
                        return Err(BAD_TYPE);
                    }
                    self.raw_audio = Some(RawAudio {
                        input,
                        encoder: None,
                        pending: VecDeque::new(),
                        start: None,
                        frames: 0,
                    });
                }
                Ok(())
            }
            Track::Video => self.accept_video(media),
        }
    }

    fn accept_video(&mut self, media: usize) -> Result<(), i32> {
        let output = self.format.as_ref().ok_or(INVALID)?;
        if attribute::<u128>(media, 10, &SUBTYPE)? == H264 {
            let input = Format::read(media)?;
            if output.width != input.width
                || output.height != input.height
                || output.configuration.is_empty()
                || output.configuration != input.configuration
            {
                return Err(BAD_TYPE);
            }
            self.raw_input = None;
            return Ok(());
        }
        let input = video_renderer::Format::read(media)?;
        if !output.configuration.is_empty()
            || input.dimensions() != (usize::from(output.width), usize::from(output.height))
            || output.width % 2 != 0
            || output.height % 2 != 0
        {
            return Err(BAD_TYPE);
        }
        self.raw_input = Some(input);
        Ok(())
    }

    pub(super) fn begin(&mut self) -> Result<(), i32> {
        if let Some(raw) = &mut self.raw_audio {
            let format = self.audio.as_ref().ok_or(INVALID)?;
            let bitrate = if format.channels == 1 {
                64_000
            } else {
                128_000
            };
            raw.encoder = Some(AacEncoder::new(format.channels, format.rate, bitrate)?);
        }
        if self.raw_input.is_some() {
            let format = self.format.as_ref().ok_or(INVALID)?;
            let encoder = Encoder::new(format.width, format.height, format.rate, format.bitrate)?;
            self.output.reset()?;
            self.encoder = Some(encoder);
            Ok(())
        } else {
            self.output.reset()?;
            self.initialize()
        }
    }

    fn initialize(&mut self) -> Result<(), i32> {
        let result = self
            .output
            .write(&initialization(self.format.as_ref(), self.audio.as_ref()));
        if let Err(error) = result {
            self.failure = Some(error);
            return Err(error);
        }
        self.initialized = true;
        while let Some(sample) = self.early_audio.pop_front() {
            self.write_sample(Track::Audio, sample)?;
        }
        self.early_bytes = 0;
        Ok(())
    }

    pub(super) fn sample(&mut self, index: usize, sample: usize) -> Result<(), i32> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        match self.streams.get(index).ok_or(INVALID_STREAM)? {
            Track::Video => self.video_sample(sample),
            Track::Audio => self.audio_sample(sample),
        }
    }

    fn audio_sample(&mut self, sample: usize) -> Result<(), i32> {
        let rate = self.audio.as_ref().ok_or(INVALID)?.rate;
        let mut timestamp = 0i64;
        status(unsafe { call(sample, 35, argument(&mut timestamp), 0, 0) })?;
        let origin = if self.format.is_some() {
            0
        } else {
            self.origin.unwrap_or(timestamp)
        };
        let ticks = timestamp
            .checked_sub(origin)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(INVALID)?;
        let time = u64::try_from(
            (u128::from(ticks) * u128::from(rate) + u128::from(TIMESCALE / 2))
                / u128::from(TIMESCALE),
        )
        .map_err(|_| INVALID)?;
        if let Some(raw) = &mut self.raw_audio {
            let data = renderer::sample_data(sample)?;
            let packets = raw.push(time, &data)?;
            if self.format.is_none() {
                self.origin = Some(origin);
            }
            for packet in packets {
                if let Err(error) = self.queue_audio(packet) {
                    self.failure = Some(error);
                    return Err(error);
                }
            }
            return Ok(());
        }
        let duration = 1024;
        if time < self.audio_end {
            return Err(INVALID);
        }
        let data = renderer::sample_data(sample)?;
        if data.is_empty() || data.len() > 64 * 1024 {
            return Err(BAD_TYPE);
        }
        let sample = EncodedSample {
            time,
            duration,
            offset: 0,
            key: true,
            data,
        };
        self.queue_audio(sample)?;
        if self.format.is_none() {
            self.origin = Some(origin);
        }
        Ok(())
    }

    fn queue_audio(&mut self, sample: EncodedSample) -> Result<(), i32> {
        let end = sample
            .time
            .checked_add(u64::from(sample.duration))
            .ok_or(INVALID)?;
        if sample.time < self.audio_end {
            return Err(INVALID);
        }
        if self.initialized {
            self.write_sample(Track::Audio, sample)?;
        } else {
            if self.early_audio.len() >= 4096
                || self.early_bytes + sample.data.len() > 8 * 1024 * 1024
            {
                return Err(NOT_ACCEPTING);
            }
            self.early_bytes += sample.data.len();
            self.early_audio.push_back(sample);
        }
        self.audio_end = end;
        Ok(())
    }

    fn video_sample(&mut self, sample: usize) -> Result<(), i32> {
        let (mut presentation, mut duration) = (0i64, 0i64);
        status(unsafe { call(sample, 35, argument(&mut presentation), 0, 0) })?;
        let format = self.format.as_mut().ok_or(INVALID)?;
        let hr = unsafe { call(sample, 37, argument(&mut duration), 0, 0) };
        if hr == 0xc00d36c9u32 as i32 && self.raw_input.is_some() {
            duration =
                (u64::from(TIMESCALE) * u64::from(format.rate.1) / u64::from(format.rate.0)) as i64;
        } else {
            status(hr)?;
        }
        let duration = u32::try_from(duration)
            .ok()
            .filter(|&value| value != 0)
            .ok_or(INVALID)?;
        let decode = match attribute::<u64>(sample, 8, &DECODE_TIME) {
            Ok(value) => value as i64,
            Err(NO_ATTRIBUTE) => presentation,
            Err(error) => return Err(error),
        };
        let origin = if self.audio.is_some() {
            0
        } else {
            self.origin.unwrap_or(decode)
        };
        let time = decode
            .checked_sub(origin)
            .and_then(|time| u64::try_from(time).ok())
            .ok_or(INVALID)?;
        if time < self.decode_end
            || self
                .pending
                .as_ref()
                .is_some_and(|sample| time <= sample.time)
        {
            return Err(INVALID);
        }
        let offset = presentation
            .checked_sub(decode)
            .and_then(|time| i32::try_from(time).ok())
            .ok_or(INVALID)?;
        time.checked_add(u64::from(duration)).ok_or(INVALID)?;
        let bytes = renderer::sample_data(sample)?;
        let encoded;
        let bytes = if let Some(input) = self.raw_input {
            let planes = input.i420(&bytes)?;
            let Some(encoder) = &mut self.encoder else {
                return Err(INVALID);
            };
            encoded = match encoder.encode([&planes[0], &planes[1], &planes[2]]) {
                Ok(encoded) => encoded,
                Err(error) => {
                    self.failure = Some(error);
                    return Err(error);
                }
            };
            &encoded
        } else {
            &bytes
        };
        let initialize = self.raw_input.is_some() && self.origin.is_none();
        let mut prepare = || {
            if initialize {
                format.configuration = configuration(bytes)?;
            }
            let (data, idr) = packet(bytes, &format.configuration)?;
            if self.origin.is_none() && !idr {
                return Err(BAD_TYPE);
            }
            Ok((data, idr))
        };
        let (data, idr) = match prepare() {
            Ok(data) => data,
            Err(error) => {
                if self.raw_input.is_some() {
                    self.failure = Some(error);
                }
                return Err(error);
            }
        };
        if initialize {
            self.initialize()?;
        }
        let sample = EncodedSample {
            time,
            duration,
            offset,
            key: idr,
            data,
        };
        if self.raw_input.is_some() {
            // Capture intervals vary. Keep one encoded sample until the following
            // timestamp so that the nominal frame duration cannot overlap it.
            if let Some(mut previous) = self.pending.take() {
                previous.duration = u64::from(previous.duration).min(time - previous.time) as u32;
                self.write_sample(Track::Video, previous)?;
            }
            self.pending = Some(sample);
        } else {
            self.write_sample(Track::Video, sample)?;
        }
        self.origin = Some(origin);
        Ok(())
    }

    fn write_sample(&mut self, track: Track, sample: EncodedSample) -> Result<(), i32> {
        let sequence = self.sequence.checked_add(1).ok_or(INVALID)?;
        let boxes = fragment(
            self.sequence,
            track,
            sample.time,
            sample.duration,
            sample.offset,
            sample.key,
            sample.data.len() as u32,
        );
        let result = self
            .output
            .write(&boxes)
            .and_then(|()| self.output.write(&sample.data));
        if let Err(error) = result {
            self.failure = Some(error);
            return Err(error);
        }
        if matches!(track, Track::Video) {
            self.decode_end = sample.time + u64::from(sample.duration);
        }
        self.sequence = sequence;
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<(), i32> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.raw_input.is_some() && self.origin.is_none() {
            return Err(0xc00d36b2u32 as i32); // MF_E_INVALIDREQUEST
        }
        if let Some(sample) = self.pending.take() {
            self.write_sample(Track::Video, sample)?;
        }
        if let Some(raw) = &mut self.raw_audio {
            for packet in raw.finish()? {
                self.queue_audio(packet)?;
            }
        }
        self.output.flush()
    }

    pub(super) fn flush(&mut self) -> Result<(), i32> {
        self.failure.map_or_else(|| self.output.flush(), Err)
    }
}

struct Boxes(Vec<u8>);
impl Boxes {
    fn box_(&mut self, kind: &[u8; 4], contents: impl FnOnce(&mut Self)) {
        let start = self.0.len();
        self.u32(0);
        self.bytes(kind);
        contents(self);
        let size = (self.0.len() - start) as u32;
        self.0[start..start + 4].copy_from_slice(&size.to_be_bytes());
    }
    fn full(&mut self, kind: &[u8; 4], flags: u32, contents: impl FnOnce(&mut Self)) {
        self.box_(kind, |b| {
            b.u32(flags);
            contents(b);
        });
    }
    fn bytes(&mut self, value: &[u8]) {
        self.0.extend(value);
    }
    fn zeros(&mut self, count: usize) {
        self.0.resize(self.0.len() + count, 0);
    }
    fn u16(&mut self, value: u16) {
        self.bytes(&value.to_be_bytes());
    }
    fn u32(&mut self, value: u32) {
        self.bytes(&value.to_be_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.bytes(&value.to_be_bytes());
    }
    fn matrix(&mut self) {
        for value in [65536, 0, 0, 0, 65536, 0, 0, 0, 0x40000000] {
            self.u32(value);
        }
    }
}

fn initialization(video: Option<&Format>, audio: Option<&AudioFormat>) -> Vec<u8> {
    let mut boxes = Boxes(Vec::new());
    boxes.box_(b"ftyp", |b| {
        b.bytes(b"isom\0\0\x02\0isomiso6mp41");
        if video.is_some() {
            b.bytes(b"avc1");
        }
    });
    boxes.box_(b"moov", |b| {
        b.full(b"mvhd", 0, |b| {
            b.zeros(8);
            b.u32(TIMESCALE);
            b.u32(0);
            b.u32(65536);
            b.u16(256);
            b.zeros(10);
            b.matrix();
            b.zeros(24);
            b.u32(if audio.is_some() { 3 } else { 2 });
        });
        if let Some(video) = video {
            track(
                b,
                Track::Video,
                TIMESCALE,
                (video.width, video.height),
                |b| {
                    b.box_(b"avc1", |b| {
                        b.zeros(6);
                        b.u16(1);
                        b.zeros(16);
                        b.u16(video.width);
                        b.u16(video.height);
                        b.u32(72 << 16);
                        b.u32(72 << 16);
                        b.u32(0);
                        b.u16(1);
                        b.zeros(32);
                        b.u16(24);
                        b.u16(u16::MAX);
                        b.box_(b"avcC", |b| b.bytes(&video.configuration));
                    });
                },
            );
        }
        if let Some(audio) = audio {
            track(b, Track::Audio, audio.rate, (0, 0), |b| {
                b.box_(b"mp4a", |b| {
                    b.zeros(6);
                    b.u16(1);
                    b.zeros(8);
                    b.u16(audio.channels);
                    b.u16(16);
                    b.zeros(4);
                    b.u32(audio.rate << 16);
                    b.full(b"esds", 0, |b| {
                        // ES_Descriptor, DecoderConfig (AAC audio), and SLConfig.
                        b.bytes(&[3, 25, 0, 2, 0, 4, 17, 0x40, 0x15]);
                        b.zeros(11);
                        b.bytes(&[5, 2]);
                        b.bytes(&audio.configuration);
                        b.bytes(&[6, 1, 2]);
                    });
                });
            });
        }
        b.box_(b"mvex", |b| {
            for (exists, track) in [
                (video.is_some(), Track::Video),
                (audio.is_some(), Track::Audio),
            ] {
                if exists {
                    b.full(b"trex", 0, |b| {
                        b.u32(track as u32);
                        b.u32(1);
                        b.zeros(12);
                    });
                }
            }
        });
    });
    boxes.0
}

fn track(
    b: &mut Boxes,
    track: Track,
    rate: u32,
    dimensions: (u16, u16),
    sample_entry: impl FnOnce(&mut Boxes),
) {
    let audio = matches!(track, Track::Audio);
    b.box_(b"trak", |b| {
        b.full(b"tkhd", 7, |b| {
            b.zeros(8);
            b.u32(track as u32);
            b.zeros(20);
            b.u16(if audio { 256 } else { 0 });
            b.u16(0);
            b.matrix();
            b.u32(u32::from(dimensions.0) << 16);
            b.u32(u32::from(dimensions.1) << 16);
        });
        b.box_(b"mdia", |b| {
            b.full(b"mdhd", 0, |b| {
                b.zeros(8);
                b.u32(rate);
                b.u32(0);
                b.u16(0x55c4);
                b.u16(0);
            });
            b.full(b"hdlr", 0, |b| {
                b.u32(0);
                b.bytes(if audio { b"soun" } else { b"vide" });
                b.zeros(12);
                b.bytes(if audio {
                    b"SoundHandler\0"
                } else {
                    b"VideoHandler\0"
                });
            });
            b.box_(b"minf", |b| {
                if audio {
                    b.full(b"smhd", 0, |b| b.zeros(4));
                } else {
                    b.full(b"vmhd", 1, |b| b.zeros(8));
                }
                b.box_(b"dinf", |b| {
                    b.full(b"dref", 0, |b| {
                        b.u32(1);
                        b.full(b"url ", 1, |_| {});
                    });
                });
                b.box_(b"stbl", |b| {
                    b.full(b"stsd", 0, |b| {
                        b.u32(1);
                        sample_entry(b);
                    });
                    for name in [b"stts", b"stsc", b"stco"] {
                        b.full(name, 0, |b| b.u32(0));
                    }
                    b.full(b"stsz", 0, |b| b.zeros(8));
                });
            });
        });
    });
}

fn fragment(
    sequence: u32,
    track: Track,
    time: u64,
    duration: u32,
    offset: i32,
    key: bool,
    length: u32,
) -> Vec<u8> {
    let mut boxes = Boxes(Vec::new());
    let mut data_offset = 0;
    boxes.box_(b"moof", |b| {
        b.full(b"mfhd", 0, |b| b.u32(sequence));
        b.box_(b"traf", |b| {
            b.full(b"tfhd", 0x020000, |b| b.u32(track as u32));
            b.full(b"tfdt", 0x01000000, |b| b.u64(time));
            b.full(b"trun", 0x01000f01, |b| {
                b.u32(1);
                data_offset = b.0.len();
                b.u32(0);
                b.u32(duration);
                b.u32(length);
                b.u32(if key { 0x02000000 } else { 0x01010000 });
                b.u32(offset as u32);
            });
        });
    });
    let offset = (boxes.0.len() as u32 + 8).to_be_bytes();
    boxes.0[data_offset..data_offset + 4].copy_from_slice(&offset);
    boxes.u32(length + 8);
    boxes.bytes(b"mdat");
    boxes.0
}
