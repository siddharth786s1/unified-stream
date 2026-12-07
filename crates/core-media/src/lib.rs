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

static FFMPEG_INIT: OnceLock<Result<(), String>> = OnceLock::new();

pub(crate) fn ensure_ffmpeg_init() -> Result<(), MediaError> {
    FFMPEG_INIT
        .get_or_init(|| ffmpeg_next::init().map_err(|e| e.to_string()))
        .as_ref()
        .map(|_| ())
        .map_err(|e| MediaError::FfmpegInit(e.clone()))
}
