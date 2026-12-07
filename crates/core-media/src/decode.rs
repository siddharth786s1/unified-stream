//! Hardware-accelerated (`D3D11VA`) and software video decoding via FFmpeg.

use std::ptr;

use ffmpeg_next::codec::{decoder, Id as CodecId};
use ffmpeg_next::ffi;
use ffmpeg_next::format::Pixel;
use ffmpeg_next::frame::Video as VideoFrame;
use ffmpeg_next::software::scaling::{Context as SwsContext, Flags as SwsFlags};
use ffmpeg_next::Packet;

use crate::{ensure_ffmpeg_init, MediaError, VideoCodec};

/// Decoded video frame in tightly packed top-down BGRA format.
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// FFmpeg video decoder with `D3D11VA` hardware acceleration and automatic software fallback.
pub struct VideoDecoder {
    decoder: ffmpeg_next::decoder::Video,
    hw_accelerated: bool,
    sws: Option<SwsContext>,
    sws_params: (Pixel, u32, u32),
    bgra_frame: VideoFrame,
}

impl VideoDecoder {
    /// Creates a new decoder for `codec`, attempting `D3D11VA` hardware acceleration first
    /// and falling back to software decoding if unavailable.
    pub fn new(codec: VideoCodec) -> Result<Self, MediaError> {
        ensure_ffmpeg_init()?;

        let codec_id = match codec {
            VideoCodec::H264 => CodecId::H264,
            VideoCodec::Hevc => CodecId::HEVC,
        };

        let ff_codec = decoder::find(codec_id)
            .ok_or_else(|| MediaError::CodecNotFound(format!("decoder for {codec:?}")))?;

        let mut ctx = ffmpeg_next::codec::context::Context::new_with_codec(ff_codec);
        let mut hw_accelerated = false;

        unsafe {
            let mut hw_device_ctx: *mut ffi::AVBufferRef = ptr::null_mut();
            let ret = ffi::av_hwdevice_ctx_create(
                &mut hw_device_ctx,
                ffi::AVHWDeviceType::AV_HWDEVICE_TYPE_D3D11VA,
                ptr::null(),
                ptr::null_mut(),
                0,
            );
            if ret == 0 && !hw_device_ctx.is_null() {
                (*ctx.as_mut_ptr()).hw_device_ctx = ffi::av_buffer_ref(hw_device_ctx);
                ffi::av_buffer_unref(&mut hw_device_ctx);
                hw_accelerated = true;
            }
        }

        let video_decoder = ctx
            .decoder()
            .video()
            .map_err(|e| MediaError::Decode(e.to_string()))?;

        Ok(Self {
            decoder: video_decoder,
            hw_accelerated,
            sws: None,
            sws_params: (Pixel::None, 0, 0),
            bgra_frame: VideoFrame::empty(),
        })
    }

    /// Returns `true` if `D3D11VA` hardware device context was attached.
    pub fn is_hw_accelerated(&self) -> bool {
        self.hw_accelerated
    }

    /// Decodes an encoded packet and returns a `DecodedFrame` if one is ready.
    pub fn decode(&mut self, data: &[u8]) -> Result<Option<DecodedFrame>, MediaError> {
        let packet = Packet::copy(data);
        self.decoder
            .send_packet(&packet)
            .map_err(|e| MediaError::Decode(e.to_string()))?;

        let mut raw_frame = VideoFrame::empty();
        match self.decoder.receive_frame(&mut raw_frame) {
            Ok(()) => {}
            Err(ffmpeg_next::Error::Other { errno }) if errno == ffmpeg_next::ffi::EAGAIN => {
                return Ok(None);
            }
            Err(ffmpeg_next::Error::Eof) => return Ok(None),
            Err(e) => return Err(MediaError::Decode(e.to_string())),
        }

        let cpu_frame = if unsafe { !(*raw_frame.as_ptr()).hw_frames_ctx.is_null() } {
            let mut sw_frame = VideoFrame::empty();
            let ret = unsafe {
                ffi::av_hwframe_transfer_data(sw_frame.as_mut_ptr(), raw_frame.as_ptr(), 0)
            };
            if ret < 0 {
                return Err(MediaError::Decode(format!(
                    "av_hwframe_transfer_data failed with code {ret}"
                )));
            }
            sw_frame
        } else {
            raw_frame
        };

        let width = cpu_frame.width();
        let height = cpu_frame.height();
        let src_fmt = cpu_frame.format();
        if width == 0 || height == 0 {
            return Err(MediaError::InvalidDimensions { width, height });
        }

        if self.sws.is_none() || self.sws_params != (src_fmt, width, height) {
            self.sws = Some(
                SwsContext::get(
                    src_fmt,
                    width,
                    height,
                    Pixel::BGRA,
                    width,
                    height,
                    SwsFlags::BILINEAR,
                )
                .map_err(|e| MediaError::Decode(e.to_string()))?,
            );
            self.bgra_frame = VideoFrame::new(Pixel::BGRA, width, height);
            self.sws_params = (src_fmt, width, height);
        }

        self.sws
            .as_mut()
            .expect("sws initialized above")
            .run(&cpu_frame, &mut self.bgra_frame)
            .map_err(|e| MediaError::Decode(e.to_string()))?;

        let row_bytes = (width * 4) as usize;
        let stride = self.bgra_frame.stride(0);
        let src_plane = self.bgra_frame.data(0);
        let mut bgra = vec![0u8; row_bytes * height as usize];
        for y in 0..height as usize {
            let src_start = y * stride;
            let dst_start = y * row_bytes;
            bgra[dst_start..dst_start + row_bytes]
                .copy_from_slice(&src_plane[src_start..src_start + row_bytes]);
        }

        Ok(Some(DecodedFrame {
            width,
            height,
            bgra,
        }))
    }
}
