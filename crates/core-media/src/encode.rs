//! Low-latency hardware/software video encoding via FFmpeg.

use ffmpeg_next::codec::encoder;
use ffmpeg_next::format::Pixel;
use ffmpeg_next::frame::Video as VideoFrame;
use ffmpeg_next::picture::Type as PictureType;
use ffmpeg_next::software::scaling::{Context as SwsContext, Flags as SwsFlags};
use ffmpeg_next::{Dictionary, Packet, Rational};
use windows::Win32::Graphics::Direct3D11::{
    ID3D11Texture2D, D3D11_CPU_ACCESS_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};

use crate::capture::{CapturedFrame, FrameStorage};
use crate::{ensure_ffmpeg_init, MediaError, VideoCodec};

/// Zero-B-frame low-latency video encoder with automatic hardware encoder selection
/// (`*_nvenc`, `*_amf`, `*_qsv`) and software fallback (`libx264` / `libx265`).
pub struct VideoEncoder {
    encoder: ffmpeg_next::encoder::Video,
    codec_name: String,
    input_format: Pixel,
    width: u32,
    height: u32,
    sws: Option<SwsContext>,
    sws_src_dims: (u32, u32),
    src_frame: VideoFrame,
    dst_frame: VideoFrame,
    staging_bgra: Vec<u8>,
    frame_index: i64,
    force_idr_next: bool,
}

impl VideoEncoder {
    /// Creates a new low-latency encoder for `codec` at `width x height`, `fps`, and `bitrate_bps`.
    pub fn new(
        codec: VideoCodec,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
    ) -> Result<Self, MediaError> {
        ensure_ffmpeg_init()?;

        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(MediaError::InvalidDimensions { width, height });
        }
        if fps == 0 {
            return Err(MediaError::Encode(
                "fps must be greater than zero".to_string(),
            ));
        }

        let candidates: &[&str] = match codec {
            VideoCodec::H264 => &["h264_nvenc", "h264_amf", "h264_qsv", "libx264"],
            VideoCodec::Hevc => &["hevc_nvenc", "hevc_amf", "hevc_qsv", "libx265"],
        };

        let mut last_err = String::new();
        for &name in candidates {
            let Some(ff_codec) = encoder::find_by_name(name) else {
                continue;
            };

            let is_hw = !name.starts_with("libx");
            let pix_fmt = if is_hw { Pixel::NV12 } else { Pixel::YUV420P };

            let ctx = ffmpeg_next::codec::context::Context::new_with_codec(ff_codec);
            let mut video = match ctx.encoder().video() {
                Ok(v) => v,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };

            video.set_width(width);
            video.set_height(height);
            video.set_time_base(Rational::new(1, fps as i32));
            video.set_frame_rate(Some(Rational::new(fps as i32, 1)));
            video.set_bit_rate(bitrate_bps as usize);
            video.set_max_b_frames(0);
            video.set_gop(fps * 2);
            video.set_format(pix_fmt);

            let opts = encoder_options(name);
            match video.open_with(opts) {
                Ok(opened) => {
                    let src_frame = VideoFrame::new(Pixel::BGRA, width, height);
                    let dst_frame = VideoFrame::new(pix_fmt, width, height);
                    return Ok(Self {
                        encoder: opened,
                        codec_name: name.to_string(),
                        input_format: pix_fmt,
                        width,
                        height,
                        sws: None,
                        sws_src_dims: (0, 0),
                        src_frame,
                        dst_frame,
                        staging_bgra: Vec::new(),
                        frame_index: 0,
                        force_idr_next: false,
                    });
                }
                Err(e) => {
                    last_err = format!("{name}: {e}");
                }
            }
        }

        Err(MediaError::CodecNotFound(format!(
            "no working encoder for {codec:?} ({last_err})"
        )))
    }

    /// Returns the selected FFmpeg encoder name (e.g. `h264_nvenc` or `libx264`).
    pub fn codec_name(&self) -> &str {
        &self.codec_name
    }

    /// Forces the next encoded frame to be an IDR keyframe.
    pub fn force_idr(&mut self) {
        self.force_idr_next = true;
    }

    /// Encodes a [`CapturedFrame`] and returns Annex B elementary stream bytes (empty if buffered).
    pub fn encode(&mut self, frame: &CapturedFrame) -> Result<Vec<u8>, MediaError> {
        let (src_w, src_h) = (frame.width, frame.height);
        if src_w == 0 || src_h == 0 {
            return Err(MediaError::InvalidDimensions {
                width: src_w,
                height: src_h,
            });
        }

        let bgra_slice: &[u8] = match &frame.storage {
            FrameStorage::CpuBgra(bytes) => {
                let expected = (src_w * src_h * 4) as usize;
                if bytes.len() < expected {
                    return Err(MediaError::InvalidPixelBuffer(format!(
                        "expected at least {expected} BGRA bytes, got {}",
                        bytes.len()
                    )));
                }
                bytes
            }
            FrameStorage::D3D11Texture(tex) => {
                read_d3d11_texture_bgra(tex, src_w, src_h, &mut self.staging_bgra)?;
                &self.staging_bgra
            }
        };

        if self.sws.is_none() || self.sws_src_dims != (src_w, src_h) {
            self.src_frame = VideoFrame::new(Pixel::BGRA, src_w, src_h);
            self.sws = Some(
                SwsContext::get(
                    Pixel::BGRA,
                    src_w,
                    src_h,
                    self.input_format,
                    self.width,
                    self.height,
                    SwsFlags::BILINEAR,
                )
                .map_err(|e| MediaError::Encode(e.to_string()))?,
            );
            self.sws_src_dims = (src_w, src_h);
        }

        let row_bytes = (src_w * 4) as usize;
        let stride = self.src_frame.stride(0);
        let dst_plane = self.src_frame.data_mut(0);
        for y in 0..src_h as usize {
            let src_start = y * row_bytes;
            let dst_start = y * stride;
            dst_plane[dst_start..dst_start + row_bytes]
                .copy_from_slice(&bgra_slice[src_start..src_start + row_bytes]);
        }

        self.sws
            .as_mut()
            .expect("sws initialized above")
            .run(&self.src_frame, &mut self.dst_frame)
            .map_err(|e| MediaError::Encode(e.to_string()))?;

        self.dst_frame.set_pts(Some(self.frame_index));
        self.frame_index += 1;

        if self.force_idr_next {
            self.dst_frame.set_kind(PictureType::I);
            self.force_idr_next = false;
        } else {
            self.dst_frame.set_kind(PictureType::None);
        }

        self.encoder
            .send_frame(&self.dst_frame)
            .map_err(|e| MediaError::Encode(e.to_string()))?;

        self.drain_packets()
    }

    /// Flushes any buffered packets from the encoder.
    pub fn flush(&mut self) -> Result<Vec<u8>, MediaError> {
        self.encoder
            .send_eof()
            .map_err(|e| MediaError::Encode(e.to_string()))?;
        self.drain_packets()
    }

    fn drain_packets(&mut self) -> Result<Vec<u8>, MediaError> {
        let mut out = Vec::new();
        let mut packet = Packet::empty();
        loop {
            match self.encoder.receive_packet(&mut packet) {
                Ok(()) => {
                    if let Some(data) = packet.data() {
                        out.extend_from_slice(data);
                    }
                }
                Err(ffmpeg_next::Error::Other { errno }) if errno == ffmpeg_next::ffi::EAGAIN => {
                    break;
                }
                Err(ffmpeg_next::Error::Eof) => break,
                Err(e) => return Err(MediaError::Encode(e.to_string())),
            }
        }
        Ok(out)
    }
}

fn encoder_options(name: &str) -> Dictionary<'static> {
    let mut opts = Dictionary::new();
    opts.set("bf", "0");
    if name.ends_with("_nvenc") {
        opts.set("preset", "p1");
        opts.set("tune", "ull");
        opts.set("zerolatency", "1");
        opts.set("delay", "0");
    } else if name.ends_with("_amf") {
        opts.set("usage", "ultralowlatency");
        opts.set("quality", "speed");
    } else if name.ends_with("_qsv") {
        opts.set("preset", "veryfast");
        opts.set("look_ahead", "0");
    } else if name == "libx264" || name == "libx265" {
        opts.set("preset", "ultrafast");
        opts.set("tune", "zerolatency");
    }
    opts
}

fn read_d3d11_texture_bgra(
    tex: &ID3D11Texture2D,
    width: u32,
    height: u32,
    out: &mut Vec<u8>,
) -> Result<(), MediaError> {
    unsafe {
        let device = tex
            .GetDevice()
            .map_err(|e| MediaError::D3d11(e.to_string()))?;
        let context = device
            .GetImmediateContext()
            .map_err(|e| MediaError::D3d11(e.to_string()))?;

        let mut desc = D3D11_TEXTURE2D_DESC::default();
        tex.GetDesc(&mut desc);

        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width,
            Height: desc.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: desc.Format,
            SampleDesc: desc.SampleDesc,
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };

        let mut staging: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&staging_desc, None, Some(&mut staging))
            .map_err(|e| MediaError::D3d11(e.to_string()))?;
        let staging = staging.ok_or_else(|| {
            MediaError::D3d11("CreateTexture2D for staging returned null".to_string())
        })?;

        context.CopyResource(&staging, tex);

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .map_err(|e| MediaError::D3d11(e.to_string()))?;

        let row_bytes = (width * 4) as usize;
        out.resize((width * height * 4) as usize, 0);
        let src_ptr = mapped.pData as *const u8;
        let pitch = mapped.RowPitch as usize;
        for y in 0..height as usize {
            let src_row = std::slice::from_raw_parts(src_ptr.add(y * pitch), row_bytes);
            let dst_start = y * row_bytes;
            out[dst_start..dst_start + row_bytes].copy_from_slice(src_row);
        }

        context.Unmap(&staging, 0);
        Ok(())
    }
}
