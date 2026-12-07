//! Active-session capture, encode, input dispatch, and clipboard sync worker.

use std::time::Duration;

use anyhow::{Context, Result};
use core_input::{ClipboardWatcher, InputDispatcher, InputEvent, WindowsInputSink};
use core_media::{acquire_with_recovery, DxgiCapturer, VideoCodec, VideoEncoder};
use core_protocol::{ChannelId, ControlMessage, PermissionFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

const MAX_AGENT_DATA_FRAME_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_FPS: u32 = 60;
const DEFAULT_BITRATE_BPS: u32 = 12_000_000;
const MIN_BITRATE_BPS: u32 = 1_000_000;
const MAX_BITRATE_BPS: u32 = 100_000_000;

fn parse_video_codec(codec: &str) -> VideoCodec {
    match codec.trim().to_ascii_lowercase().as_str() {
        "hevc" | "h265" | "h.265" => VideoCodec::Hevc,
        _ => VideoCodec::H264,
    }
}

/// Permission-enforcing session input & clipboard router.
pub struct SessionInputRouter {
    permissions: PermissionFlags,
    dispatcher: InputDispatcher,
    clipboard: Option<ClipboardWatcher>,
}

impl SessionInputRouter {
    /// Creates a new [`SessionInputRouter`] enforcing `permissions`.
    pub fn new(
        permissions: PermissionFlags,
        dispatcher: InputDispatcher,
        clipboard: Option<ClipboardWatcher>,
    ) -> Self {
        Self {
            permissions,
            dispatcher,
            clipboard,
        }
    }

    /// Applies an incoming [`InputEvent`] only if the session holds the required [`PermissionFlags`].
    pub fn apply_input(&mut self, ev: InputEvent) -> Result<bool, core_input::InputError> {
        let allowed = match ev {
            InputEvent::GamepadInput(_) => self.permissions.contains(PermissionFlags::GAMEPAD),
            InputEvent::KeyDown(_)
            | InputEvent::KeyUp(_)
            | InputEvent::MouseMoveRelative { .. }
            | InputEvent::MouseDown(_)
            | InputEvent::MouseUp(_)
            | InputEvent::MouseWheel { .. } => {
                self.permissions.contains(PermissionFlags::MOUSE_KEYBOARD)
            }
        };
        if !allowed {
            return Ok(false);
        }
        self.dispatcher.apply_event(ev)?;
        Ok(true)
    }

    /// Applies a remote clipboard text update if `PermissionFlags::CLIPBOARD` is granted.
    pub fn apply_remote_clipboard(&mut self, text: &str) -> Result<bool, core_input::InputError> {
        if !self.permissions.contains(PermissionFlags::CLIPBOARD) {
            return Ok(false);
        }
        if let Some(cb) = self.clipboard.as_mut() {
            cb.set_text(text)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Polls local clipboard changes if `PermissionFlags::CLIPBOARD` is granted.
    pub fn poll_local_clipboard(&mut self) -> Option<String> {
        if !self.permissions.contains(PermissionFlags::CLIPBOARD) {
            return None;
        }
        self.clipboard.as_mut()?.poll_text_change()
    }

    /// Releases all currently held keyboard, mouse, and gamepad inputs.
    pub fn release_all(&mut self) {
        self.dispatcher.release_all();
    }
}

/// Runs the active-session streaming worker over `session_pipe_name` until disconnect.
pub async fn run_session_streamer(
    session_pipe_name: &str,
    permissions: PermissionFlags,
) -> Result<()> {
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0u32;
    let pipe = loop {
        match ClientOptions::new().open(session_pipe_name) {
            Ok(p) => break p,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                ) && attempts < 100 =>
            {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to connect to session pipe {session_pipe_name}")
                });
            }
        }
    };
    let (mut pipe_rx, mut pipe_tx) = tokio::io::split(pipe);

    let (sink, _vigem_err) = WindowsInputSink::with_optional_vigem();
    let dispatcher = InputDispatcher::new(
        Box::new(sink),
        permissions.contains(PermissionFlags::GAMEPAD),
    );
    let clipboard = if permissions.contains(PermissionFlags::CLIPBOARD) {
        ClipboardWatcher::new().ok()
    } else {
        None
    };
    let mut router = SessionInputRouter::new(permissions, dispatcher, clipboard);

    let (video_tx, mut video_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    let (config_tx, config_rx) =
        tokio::sync::watch::channel((VideoCodec::H264, DEFAULT_BITRATE_BPS));
    let view_allowed = permissions.contains(PermissionFlags::VIEW_SCREEN);
    let capture_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    let capture_thread = if view_allowed {
        let stop_flag = std::sync::Arc::clone(&capture_stop);
        Some(std::thread::spawn(move || {
            capture_encode_loop(video_tx, config_rx, stop_flag);
        }))
    } else {
        None
    };

    let mut clip_tick = tokio::time::interval(Duration::from_millis(250));
    let mut len_buf = [0u8; 4];
    let mut video_active = view_allowed;

    loop {
        tokio::select! {
            maybe_frame = video_rx.recv(), if video_active => {
                let Some(encoded) = maybe_frame else {
                    video_active = false;
                    continue;
                };
                if write_agent_frame(&mut pipe_tx, ChannelId::Video, &encoded).await.is_err() {
                    break;
                }
            }
            _ = clip_tick.tick() => {
                if let Some(text) = router.poll_local_clipboard() {
                    if write_agent_frame(&mut pipe_tx, ChannelId::Clipboard, text.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
            read_res = pipe_rx.read_exact(&mut len_buf) => {
                if read_res.is_err() {
                    break;
                }
                let frame_len = u32::from_le_bytes(len_buf) as usize;
                if frame_len == 0 || frame_len > MAX_AGENT_DATA_FRAME_BYTES {
                    break;
                }
                let mut frame = vec![0u8; frame_len];
                if pipe_rx.read_exact(&mut frame).await.is_err() {
                    break;
                }
                let Ok(ch) = ChannelId::try_from(frame[0]) else {
                    continue;
                };
                let payload = &frame[1..];
                match ch {
                    ChannelId::Input => {
                        if let Ok(ev) = serde_json::from_slice::<InputEvent>(payload) {
                            let _ = router.apply_input(ev);
                        }
                    }
                    ChannelId::Clipboard => {
                        if let Ok(text) = std::str::from_utf8(payload) {
                            let _ = router.apply_remote_clipboard(text);
                        }
                    }
                    ChannelId::Control => {
                        if let Ok(ControlMessage::StreamConfig(cfg)) =
                            ControlMessage::decode_prost(payload)
                        {
                            let codec = parse_video_codec(&cfg.codec);
                            let bitrate = cfg.max_bitrate_bps.clamp(MIN_BITRATE_BPS, MAX_BITRATE_BPS);
                            let _ = config_tx.send((codec, bitrate));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    capture_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    drop(video_rx);
    router.release_all();
    if let Some(handle) = capture_thread {
        let _ = handle.join();
    }
    Ok(())
}

async fn write_agent_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    channel: ChannelId,
    payload: &[u8],
) -> std::io::Result<()> {
    let total_len = (1 + payload.len()) as u32;
    writer.write_all(&total_len.to_le_bytes()).await?;
    writer.write_u8(channel.as_u8()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

fn capture_encode_loop(
    video_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    mut config_rx: tokio::sync::watch::Receiver<(VideoCodec, u32)>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    if std::env::var_os("UNIFIED_STREAM_SYNTHETIC_VIDEO").is_some() {
        let mut seq: u64 = 0;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let payload = format!("SYNTHETIC_FRAME_{seq:06}").into_bytes();
            if video_tx.blocking_send(payload).is_err() {
                break;
            }
            seq = seq.wrapping_add(1);
            std::thread::sleep(Duration::from_millis(16));
        }
        return;
    }

    let mut capturer = loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        match DxgiCapturer::new(0) {
            Ok(c) => break c,
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    };
    let mut encoder: Option<(u32, u32, VideoCodec, u32, VideoEncoder)> = None;

    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        let frame = match acquire_with_recovery(&mut capturer, 16) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(16));
                continue;
            }
        };

        let (codec, bitrate_bps) = *config_rx.borrow_and_update();
        let needs_reinit = encoder.as_ref().is_none_or(|(w, h, c, b, _)| {
            *w != frame.width || *h != frame.height || *c != codec || *b != bitrate_bps
        });
        if needs_reinit {
            let Ok(enc) =
                VideoEncoder::new(codec, frame.width, frame.height, DEFAULT_FPS, bitrate_bps)
            else {
                continue;
            };
            encoder = Some((frame.width, frame.height, codec, bitrate_bps, enc));
        }

        if let Some((_, _, _, _, enc)) = encoder.as_mut() {
            if let Ok(bytes) = enc.encode(&frame) {
                if !bytes.is_empty() && video_tx.blocking_send(bytes).is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core_input::{GamepadState, InputError, InputSink, MouseButton, ScanCode};

    use super::*;

    #[derive(Default)]
    struct MockSink {
        keys: Vec<(ScanCode, bool)>,
        gamepads: usize,
    }

    impl InputSink for MockSink {
        fn send_key(&mut self, scan_code: ScanCode, down: bool) -> Result<(), InputError> {
            self.keys.push((scan_code, down));
            Ok(())
        }
        fn send_mouse_move_relative(&mut self, _dx: i32, _dy: i32) -> Result<(), InputError> {
            Ok(())
        }
        fn send_mouse_button(
            &mut self,
            _button: MouseButton,
            _down: bool,
        ) -> Result<(), InputError> {
            Ok(())
        }
        fn send_mouse_wheel(&mut self, _dx: i32, _dy: i32) -> Result<(), InputError> {
            Ok(())
        }
        fn send_gamepad(&mut self, _state: GamepadState) -> Result<(), InputError> {
            self.gamepads += 1;
            Ok(())
        }
    }

    #[test]
    fn permission_flags_gate_keyboard_and_gamepad_inputs() {
        let dispatcher = InputDispatcher::new(Box::new(MockSink::default()), true);
        let mut router = SessionInputRouter::new(PermissionFlags::VIEW_SCREEN, dispatcher, None);

        assert!(!router
            .apply_input(InputEvent::KeyDown(ScanCode(0x1E)))
            .unwrap());
        assert!(!router
            .apply_input(InputEvent::GamepadInput(GamepadState::neutral()))
            .unwrap());

        let dispatcher2 = InputDispatcher::new(Box::new(MockSink::default()), true);
        let mut router2 = SessionInputRouter::new(
            PermissionFlags::VIEW_SCREEN | PermissionFlags::MOUSE_KEYBOARD,
            dispatcher2,
            None,
        );
        assert!(router2
            .apply_input(InputEvent::KeyDown(ScanCode(0x1E)))
            .unwrap());
        assert!(!router2
            .apply_input(InputEvent::GamepadInput(GamepadState::neutral()))
            .unwrap());
        router2.release_all();
    }
}
