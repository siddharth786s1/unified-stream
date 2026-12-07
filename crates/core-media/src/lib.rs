//! DXGI/WGC/GDI capture, FFmpeg hardware encode/decode, and D3D11 presentation.

pub mod capture;
pub mod decode;
pub mod encode;
pub mod renderer;

use std::sync::OnceLock;
use thiserror::Error;

pub use capture::{
    acquire_with_recovery, CaptureError, CaptureSource, CapturedFrame, DxgiCapturer, FrameStorage,
    GdiCapturer,
};
pub use decode::{DecodedFrame, VideoDecoder};
pub use encode::VideoEncoder;
pub use renderer::D3d11Presenter;

/// Supported video codecs for hardware/software encode and decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Hevc,
}

/// Errors returned by video encoding, decoding, and D3D11 presentation.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error("capture error: {0}")]
    Capture(#[from] CaptureError),

    #[error("ffmpeg initialization failed: {0}")]
    FfmpegInit(String),

    #[error("no suitable codec found: {0}")]
    CodecNotFound(String),

    #[error("invalid video dimensions {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },

    #[error("invalid pixel buffer: {0}")]
    InvalidPixelBuffer(String),

    #[error("encode error: {0}")]
    Encode(String),

    #[error("decode error: {0}")]
    Decode(String),

    #[error("d3d11 error: {0}")]
    D3d11(String),

    #[error("invalid window handle")]
    InvalidWindowHandle,
}

/// Maximum supported video width or height (16K) to prevent OOM on malformed inputs.
pub const MAX_VIDEO_DIMENSION: u32 = 16_384;

static FFMPEG_INIT: OnceLock<Result<(), String>> = OnceLock::new();

pub(crate) fn ensure_ffmpeg_init() -> Result<(), MediaError> {
    FFMPEG_INIT
        .get_or_init(|| ffmpeg_next::init().map_err(|e| e.to_string()))
        .as_ref()
        .map(|_| ())
        .map_err(|e| MediaError::FfmpegInit(e.clone()))
}

/// Computes `width * height * 4` in `usize` with dimension bounds and overflow checks.
pub(crate) fn bgra_byte_len(width: u32, height: u32) -> Result<usize, MediaError> {
    if width == 0 || height == 0 || width > MAX_VIDEO_DIMENSION || height > MAX_VIDEO_DIMENSION {
        return Err(MediaError::InvalidDimensions { width, height });
    }
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(MediaError::InvalidDimensions { width, height })
}
