use core_media::{
    capture::{
        acquire_with_recovery, CaptureError, CaptureSource, CapturedFrame, DxgiCapturer,
        FrameStorage,
    },
    decode::VideoDecoder,
    encode::VideoEncoder,
    renderer::D3d11Presenter,
    MediaError, VideoCodec, MAX_VIDEO_DIMENSION,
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
    assert_eq!(decoded.bgra.len(), (width * height * 4) as usize);

    // Verify non-uniform pixel fidelity across the decoded gradient.
    let first_px = &decoded.bgra[0..4];
    let mid_idx = ((height / 2 * width + width / 2) * 4) as usize;
    let mid_px = &decoded.bgra[mid_idx..mid_idx + 4];
    assert_ne!(
        first_px, mid_px,
        "decoded gradient frame should not be uniform"
    );
    assert_eq!(first_px[3], 255);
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

    let mut bgra = vec![0u8; (width * height * 4) as usize];
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            bgra[idx] = ((x * 2) % 256) as u8;
            bgra[idx + 1] = ((y * 2) % 256) as u8;
            bgra[idx + 2] = 128;
            bgra[idx + 3] = 255;
        }
    }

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

    let mut decoded_frames = decoder
        .decode_frames(&encoded)
        .expect("HEVC decode should succeed");
    if decoded_frames.is_empty() {
        decoded_frames = decoder.flush().expect("HEVC flush should succeed");
    }
    let decoded = decoded_frames
        .into_iter()
        .next()
        .expect("HEVC decoder should produce a frame");
    assert_eq!(decoded.width, width);
    assert_eq!(decoded.height, height);
    assert_eq!(decoded.bgra.len(), (width * height * 4) as usize);
    assert_ne!(&decoded.bgra[0..4], &decoded.bgra[400..404]);
}

#[test]
fn decoder_drains_multiple_packets_without_stalling() {
    let width = 320u32;
    let height = 240u32;
    let mut encoder = VideoEncoder::new(VideoCodec::H264, width, height, 30, 800_000)
        .expect("encoder should initialize");
    let mut decoder = VideoDecoder::new(VideoCodec::H264).expect("decoder should initialize");

    let mut packets = Vec::new();
    for i in 0..5u32 {
        if i == 0 {
            encoder.force_idr();
        }
        let mut bgra = vec![0u8; (width * height * 4) as usize];
        for px in bgra.as_chunks_mut::<4>().0 {
            px[0] = (i * 40) as u8;
            px[1] = 100;
            px[2] = 180;
            px[3] = 255;
        }
        let frame = CapturedFrame {
            width,
            height,
            timestamp_us: u64::from(i) * 33_333,
            storage: FrameStorage::CpuBgra(bgra),
        };
        let encoded = encoder.encode(&frame).expect("encode should succeed");
        if !encoded.is_empty() {
            packets.push(encoded);
        }
    }
    let tail = encoder.flush().expect("encoder flush should succeed");
    if !tail.is_empty() {
        packets.push(tail);
    }

    let mut total_decoded = 0usize;
    for pkt in &packets {
        let frames = decoder.decode_frames(pkt).expect("decode should succeed");
        for f in &frames {
            assert_eq!(f.width, width);
            assert_eq!(f.height, height);
            assert_eq!(f.bgra.len(), (width * height * 4) as usize);
        }
        total_decoded += frames.len();
    }
    let flushed = decoder.flush().expect("decoder flush should succeed");
    total_decoded += flushed.len();

    assert_eq!(total_decoded, 5, "all 5 encoded frames should be decoded");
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
        VideoEncoder::new(
            VideoCodec::H264,
            MAX_VIDEO_DIMENSION + 2,
            720,
            60,
            4_000_000
        ),
        Err(MediaError::InvalidDimensions { .. })
    ));

    let mut encoder = VideoEncoder::new(VideoCodec::H264, 320, 240, 30, 500_000)
        .expect("encoder should initialize");
    let undersized = CapturedFrame {
        width: 320,
        height: 240,
        timestamp_us: 0,
        storage: FrameStorage::CpuBgra(vec![0u8; 320 * 240 * 4 - 1]),
    };
    assert!(matches!(
        encoder.encode(&undersized),
        Err(MediaError::InvalidPixelBuffer(_))
    ));

    assert!(matches!(
        D3d11Presenter::new(0, 1280, 720),
        Err(MediaError::InvalidWindowHandle)
    ));
    assert!(matches!(
        D3d11Presenter::new(1, MAX_VIDEO_DIMENSION + 1, 720),
        Err(MediaError::InvalidDimensions { .. })
    ));
    assert!(matches!(
        DxgiCapturer::new(999),
        Err(CaptureError::MonitorNotFound(999))
    ));
}
