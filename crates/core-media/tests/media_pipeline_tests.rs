use core_media::{
    capture::{
        acquire_with_recovery, CaptureError, CaptureSource, CapturedFrame, DxgiCapturer,
        FrameStorage,
    },
    decode::VideoDecoder,
    encode::VideoEncoder,
    renderer::D3d11Presenter,
    MediaError, VideoCodec,
};

#[test]
fn h264_synthetic_frame_roundtrip_1280x720() {
    let width = 1280u32;
    let height = 720u32;
    let fps = 60u32;
    let bitrate_bps = 4_000_000u32;

    let mut encoder = VideoEncoder::new(VideoCodec::H264, width, height, fps, bitrate_bps)
        .expect("encoder should initialize");
    let mut decoder = VideoDecoder::new(VideoCodec::H264).expect("decoder should initialize");

    // Create a synthetic 1280x720 BGRA frame with a recognizable gradient pattern.
    let mut bgra = vec![0u8; (width * height * 4) as usize];
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            bgra[idx] = (x % 256) as u8; // B
            bgra[idx + 1] = (y % 256) as u8; // G
            bgra[idx + 2] = ((x + y) % 256) as u8; // R
            bgra[idx + 3] = 255; // A
        }
    }

    encoder.force_idr();
    let frame = CapturedFrame {
        width,
        height,
        timestamp_us: 0,
        storage: FrameStorage::CpuBgra(bgra),
    };

    let mut encoded = encoder.encode(&frame).expect("encode should succeed");
    if encoded.is_empty() {
        // Some encoders buffer 1 frame; flush or send a second frame.
        let mut frame2 = frame.clone();
        frame2.timestamp_us = 16_667;
        encoded = encoder
            .encode(&frame2)
            .expect("second encode should succeed");
    }
    assert!(
        !encoded.is_empty(),
        "encoded H.264 output should not be empty"
    );

    let decoded = decoder
        .decode(&encoded)
        .expect("decode should succeed")
        .expect("decoder should produce a frame");
    assert_eq!(decoded.width, width);
    assert_eq!(decoded.height, height);
}

struct MockAccessLostCapturer {
    calls: u32,
    reset_count: u32,
    in_lost_state: bool,
}

impl MockAccessLostCapturer {
    fn new() -> Self {
        Self {
            calls: 0,
            reset_count: 0,
            in_lost_state: false,
        }
    }
}

impl CaptureSource for MockAccessLostCapturer {
    fn acquire_next_frame(
        &mut self,
        _timeout_ms: u32,
    ) -> Result<Option<CapturedFrame>, CaptureError> {
        self.calls += 1;
        if self.calls == 2 && !self.in_lost_state {
            self.in_lost_state = true;
            return Err(CaptureError::AccessLost);
        }
        if self.in_lost_state {
            return Err(CaptureError::AccessLost);
        }
        Ok(Some(CapturedFrame {
            width: 64,
            height: 64,
            timestamp_us: u64::from(self.calls) * 16_667,
            storage: FrameStorage::CpuBgra(vec![0u8; 64 * 64 * 4]),
        }))
    }

    fn reset(&mut self) -> Result<(), CaptureError> {
        self.reset_count += 1;
        self.in_lost_state = false;
        Ok(())
    }
}

#[test]
fn dxgi_access_lost_triggers_reset_and_resumes_capture() {
    let mut capturer = MockAccessLostCapturer::new();

    // First frame succeeds normally.
    let f1 = acquire_with_recovery(&mut capturer, 16)
        .expect("first acquire should succeed")
        .expect("first frame should be Some");
    assert_eq!(f1.width, 64);
    assert_eq!(capturer.reset_count, 0);

    // Second acquire hits AccessLost internally, triggers reset(), and resumes cleanly.
    let f2 = acquire_with_recovery(&mut capturer, 16)
        .expect("acquire after AccessLost recovery should succeed")
        .expect("recovered frame should be Some");
    assert_eq!(f2.width, 64);
    assert_eq!(capturer.reset_count, 1);
}

#[test]
fn hevc_synthetic_frame_roundtrip_640x360() {
    let width = 640u32;
    let height = 360u32;
    let mut encoder = VideoEncoder::new(VideoCodec::Hevc, width, height, 30, 1_500_000)
        .expect("HEVC encoder should initialize");
    let mut decoder = VideoDecoder::new(VideoCodec::Hevc).expect("HEVC decoder should initialize");

    let bgra = vec![128u8; (width * height * 4) as usize];
    encoder.force_idr();
    let frame = CapturedFrame {
        width,
        height,
        timestamp_us: 0,
        storage: FrameStorage::CpuBgra(bgra),
    };

    let mut encoded = encoder.encode(&frame).expect("HEVC encode should succeed");
    if encoded.is_empty() {
        encoded = encoder.flush().expect("HEVC flush should succeed");
    }
    assert!(
        !encoded.is_empty(),
        "encoded HEVC output should not be empty"
    );

    let decoded = decoder
        .decode(&encoded)
        .expect("HEVC decode should succeed")
        .expect("HEVC decoder should produce a frame");
    assert_eq!(decoded.width, width);
    assert_eq!(decoded.height, height);
}

#[test]
fn validation_guards_reject_invalid_inputs() {
    assert!(matches!(
        VideoEncoder::new(VideoCodec::H264, 1281, 720, 60, 4_000_000),
        Err(MediaError::InvalidDimensions {
            width: 1281,
            height: 720
        })
    ));
    assert!(matches!(
        D3d11Presenter::new(0, 1280, 720),
        Err(MediaError::InvalidWindowHandle)
    ));
    assert!(matches!(
        DxgiCapturer::new(999),
        Err(CaptureError::MonitorNotFound(999))
    ));
}
