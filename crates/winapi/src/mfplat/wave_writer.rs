//! RIFF/WAVE output for the Media Foundation sink writer.

use super::{
    renderer::{self, Format},
    sink_writer::{argument, call, status},
    Unknown, INVALID,
};
use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const CONTAINER: u128 = 0xca1cba6f91e14fac478b4abc150ff23f;
const MP4: u128 = 0x8ab21a2c62fa35bd40efb9d0dc6cd05d;
const WAVE: u128 = 0x5b93bbf8bd8763be47410f2664c3453c;
const UNSUPPORTED_TYPE: i32 = 0xc00d36c4u32 as i32;
const UNSUPPORTED_SCHEME: i32 = 0xc00d36c3u32 as i32;
const NO_ATTRIBUTE: i32 = 0xc00d36e6u32 as i32;
const IO_FAILURE: i32 = 0x80004005u32 as i32;
const FILE_TOO_LARGE: i32 = 0x800700dfu32 as i32;

pub(super) enum Output {
    Path(PathBuf),
    File(File),
    Stream(Unknown),
}

impl Output {
    pub(super) fn reset(&mut self) -> Result<(), i32> {
        match self {
            Self::Path(path) => {
                let file = File::options()
                    .create(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path)
                    .map_err(io_error)?;
                if !file.metadata().map_err(io_error)?.is_file() {
                    return Err(UNSUPPORTED_TYPE);
                }
                file.set_len(0).map_err(io_error)?;
                *self = Self::File(file);
                Ok(())
            }
            Self::File(file) => {
                file.set_len(0).map_err(io_error)?;
                file.seek(SeekFrom::Start(0)).map_err(io_error)?;
                Ok(())
            }
            Self::Stream(stream) => unsafe {
                status(call(stream.0, 5, 0, 0, 0))?;
                status(call(stream.0, 7, 0, 0, 0))
            },
        }
    }

    fn seek(&mut self, offset: u64) -> Result<(), i32> {
        match self {
            Self::File(file) => file
                .seek(SeekFrom::Start(offset))
                .map(|_| ())
                .map_err(io_error),
            Self::Stream(stream) => status(unsafe { call(stream.0, 7, offset as usize, 0, 0) }),
            Self::Path(_) => Err(IO_FAILURE),
        }
    }

    pub(super) fn write(&mut self, mut bytes: &[u8]) -> Result<(), i32> {
        match self {
            Self::File(file) => file.write_all(bytes).map_err(io_error),
            Self::Stream(stream) => {
                while !bytes.is_empty() {
                    let mut written = 0u32;
                    status(unsafe {
                        call(
                            stream.0,
                            12,
                            argument(bytes.as_ptr()),
                            bytes.len(),
                            argument(&mut written),
                        )
                    })?;
                    if written == 0 || written as usize > bytes.len() {
                        return Err(IO_FAILURE);
                    }
                    bytes = &bytes[written as usize..];
                }
                Ok(())
            }
            Self::Path(_) => Err(IO_FAILURE),
        }
    }

    pub(super) fn flush(&mut self) -> Result<(), i32> {
        match self {
            Self::File(file) => file.flush().map_err(io_error),
            Self::Stream(stream) => status(unsafe { call(stream.0, 16, 0, 0, 0) }),
            Self::Path(_) => Ok(()),
        }
    }
}

fn io_error(error: std::io::Error) -> i32 {
    (0x80070000 | crate::storage::file_error(&error)) as i32
}

pub(super) struct Writer {
    output: Output,
    format: Option<Format>,
    written: u32,
    failure: Option<i32>,
}

impl Writer {
    fn new(output: Output) -> Self {
        Self {
            output,
            format: None,
            written: 0,
            failure: None,
        }
    }
}

pub(super) enum FileWriter {
    Wave(Writer),
    Mp4(super::mp4_writer::Writer),
}

impl FileWriter {
    pub(super) fn new(url: Option<String>, stream: usize, attributes: usize) -> Result<Self, i32> {
        let container = if attributes == 0 {
            None
        } else {
            match renderer::attribute::<u128>(attributes, 10, &CONTAINER) {
                Ok(container) => Some(container),
                Err(NO_ATTRIBUTE) => None,
                Err(hr) => return Err(hr),
            }
        };
        let mut path = url.as_deref().filter(|url| !url.is_empty());
        let decoded;
        if let Some(url) = path {
            if url
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:///"))
            {
                decoded = super::source_resolver::decode_file_url(&url[8..]).ok_or(INVALID)?;
                path = Some(&decoded);
            } else if url.contains("://") && stream == 0 {
                return Err(UNSUPPORTED_SCHEME);
            }
        }
        if stream == 0 && path.is_none() {
            return Err(INVALID);
        }
        let container = container.or_else(|| {
            let extension = Path::new(path?).extension()?;
            if extension.eq_ignore_ascii_case("wav") {
                Some(WAVE)
            } else if extension.eq_ignore_ascii_case("mp4") {
                Some(MP4)
            } else {
                None
            }
        });
        if !matches!(container, Some(WAVE | MP4)) {
            return Err(UNSUPPORTED_TYPE);
        }
        let output = if let Some(stream) = unsafe { Unknown::retain(stream) } {
            let mut capabilities = 0u32;
            status(unsafe { call(stream.0, 3, argument(&mut capabilities), 0, 0) })?;
            if capabilities & 6 != 6 {
                return Err(UNSUPPORTED_TYPE);
            }
            Output::Stream(stream)
        } else {
            Output::Path(crate::storage::writable_host_path(path.unwrap()).map_err(io_error)?)
        };
        if container == Some(MP4) {
            Ok(Self::Mp4(super::mp4_writer::Writer::new(output)))
        } else {
            Ok(Self::Wave(Writer::new(output)))
        }
    }

    pub(super) fn add(&mut self, index: usize, media: usize) -> Result<(), i32> {
        match self {
            Self::Wave(writer) if index == 0 => writer.add(media),
            Self::Wave(_) => Err(0xc00d36b2u32 as i32),
            Self::Mp4(writer) => writer.add(media),
        }
    }

    pub(super) fn accept(&mut self, index: usize, media: usize) -> Result<(), i32> {
        match self {
            Self::Wave(writer) => writer.accept(media),
            Self::Mp4(writer) => writer.accept(index, media),
        }
    }

    pub(super) fn begin(&mut self) -> Result<(), i32> {
        match self {
            Self::Wave(writer) => writer.begin(),
            Self::Mp4(writer) => writer.begin(),
        }
    }

    pub(super) fn sample(&mut self, index: usize, sample: usize) -> Result<(), i32> {
        match self {
            Self::Wave(writer) => writer.sample(sample),
            Self::Mp4(writer) => writer.sample(index, sample),
        }
    }

    pub(super) fn flush(&mut self) -> Result<(), i32> {
        match self {
            Self::Wave(writer) => writer.flush(),
            Self::Mp4(writer) => writer.flush(),
        }
    }

    pub(super) fn finish(&mut self) -> Result<(), i32> {
        match self {
            Self::Wave(writer) => writer.finish(),
            Self::Mp4(writer) => writer.finish(),
        }
    }
}

impl Writer {
    pub(super) fn add(&mut self, media: usize) -> Result<(), i32> {
        let format = Format::read(media)?;
        if format.wave_fields().1 > 2 {
            return Err(renderer::BAD_TYPE);
        }
        self.format = Some(format);
        Ok(())
    }

    pub(super) fn accept(&self, media: usize) -> Result<(), i32> {
        let input = Format::read(media)?;
        if self
            .format
            .is_some_and(|output| output.wave_fields() == input.wave_fields())
        {
            Ok(())
        } else {
            Err(renderer::BAD_TYPE)
        }
    }

    pub(super) fn begin(&mut self) -> Result<(), i32> {
        let format = self.format.ok_or(INVALID)?;
        self.output.reset()?;
        self.output.write(&header(format, 0))
    }

    pub(super) fn sample(&mut self, sample: usize) -> Result<(), i32> {
        if let Some(hr) = self.failure {
            return Err(hr);
        }
        let bytes = renderer::sample_data(sample)?;
        let format = self.format.ok_or(INVALID)?;
        let frame_bytes = format.frame_bytes();
        if bytes.len() % frame_bytes != 0 {
            return Err(renderer::BAD_TYPE);
        }
        let written = self
            .written
            .checked_add(bytes.len() as u32)
            .filter(|count| *count <= u32::MAX - 64)
            .ok_or(FILE_TOO_LARGE)?;
        if let Err(hr) = self.output.write(&bytes) {
            self.failure = Some(hr);
            return Err(hr);
        }
        self.written = written;
        Ok(())
    }

    pub(super) fn flush(&mut self) -> Result<(), i32> {
        self.failure.map_or_else(|| self.output.flush(), Err)
    }

    pub(super) fn finish(&mut self) -> Result<(), i32> {
        self.flush()?;
        let format = self.format.ok_or(INVALID)?;
        if self.written % 2 != 0 {
            self.output.write(&[0])?;
        }
        let header = header(format, self.written);
        self.output.seek(0)?;
        self.output.write(&header)?;
        self.output
            .seek(header.len() as u64 + self.written as u64 + u64::from(self.written % 2))?;
        self.output.flush()
    }
}

fn header(format: Format, bytes: u32) -> Vec<u8> {
    let (tag, channels, rate, bits) = format.wave_fields();
    let align = format.frame_bytes() as u16;
    let float = tag == 3;
    let length = if float { 58 } else { 44 };
    let body = length - 8 + bytes + bytes % 2;
    let mut header = Vec::with_capacity(length as usize);
    header.extend(b"RIFF");
    header.extend(body.to_le_bytes());
    header.extend(b"WAVEfmt ");
    header.extend(if float { 18u32 } else { 16 }.to_le_bytes());
    header.extend(tag.to_le_bytes());
    header.extend(channels.to_le_bytes());
    header.extend(rate.to_le_bytes());
    header.extend((rate * u32::from(align)).to_le_bytes());
    header.extend(align.to_le_bytes());
    header.extend(bits.to_le_bytes());
    if float {
        header.extend(0u16.to_le_bytes()); // WAVEFORMATEX extension length.
        header.extend(b"fact");
        header.extend(4u32.to_le_bytes());
        header.extend((bytes / u32::from(align)).to_le_bytes());
    }
    header.extend(b"data");
    header.extend(bytes.to_le_bytes());
    header
}
