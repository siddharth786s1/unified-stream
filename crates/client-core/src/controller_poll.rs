//! 250 Hz XInput controller polling with delta-only state emission.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use core_input::{GamepadState, InputEvent};
use tokio::sync::mpsc;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::UI::Input::XboxController::{XInputGetState, XINPUT_STATE};

/// Polling interval for 250 Hz XInput sampling (4 ms).
pub const GAMEPAD_POLL_INTERVAL: Duration = Duration::from_millis(4);

/// Abstract gamepad polling backend so tests can run without physical XInput hardware.
pub trait GamepadSource: Send {
    /// Polls `user_index` (`0..=3`), returning `Some(state)` if connected or `None` if disconnected.
    fn poll_slot(&mut self, user_index: u32) -> Option<GamepadState>;
}

/// Win32 XInput polling backend using `XInputGetState`.
#[derive(Debug, Default)]
pub struct XInputGamepadSource;

impl GamepadSource for XInputGamepadSource {
    fn poll_slot(&mut self, user_index: u32) -> Option<GamepadState> {
        let mut state = XINPUT_STATE::default();
        // SAFETY: `state` is a valid mutable `XINPUT_STATE` pointer for the duration of the call.
        let res = unsafe { XInputGetState(user_index, &mut state) };
        if res != ERROR_SUCCESS.0 {
            return None;
        }
        let gp = state.Gamepad;
        Some(GamepadState {
            buttons: gp.wButtons.0,
            left_trigger: gp.bLeftTrigger,
            right_trigger: gp.bRightTrigger,
            thumb_lx: gp.sThumbLX,
            thumb_ly: gp.sThumbLY,
            thumb_rx: gp.sThumbRX,
            thumb_ry: gp.sThumbRY,
        })
    }
}

/// Stateful delta-filtering gamepad poller.
pub struct GamepadPoller {
    source: Box<dyn GamepadSource>,
    user_index: u32,
    last_state: Option<GamepadState>,
    was_connected: bool,
}

impl GamepadPoller {
    /// Creates a poller reading from `source` for controller slot `user_index`.
    pub fn new(source: Box<dyn GamepadSource>, user_index: u32) -> Self {
        Self {
            source,
            user_index,
            last_state: None,
            was_connected: false,
        }
    }

    /// Creates a poller backed by Win32 XInput for controller slot `user_index`.
    pub fn with_xinput(user_index: u32) -> Self {
        Self::new(Box::new(XInputGamepadSource), user_index)
    }

    /// Polls the controller once and returns `Some(state)` only when the state changed
    /// (or `Some(GamepadState::neutral())` once when a non-neutral controller disconnects).
    pub fn poll_delta(&mut self) -> Option<GamepadState> {
        match self.source.poll_slot(self.user_index) {
            Some(state) => {
                self.was_connected = true;
                if self.last_state != Some(state) {
                    self.last_state = Some(state);
                    Some(state)
                } else {
                    None
                }
            }
            None => {
                if self.was_connected && self.last_state != Some(GamepadState::neutral()) {
                    self.was_connected = false;
                    self.last_state = Some(GamepadState::neutral());
                    Some(GamepadState::neutral())
                } else {
                    self.was_connected = false;
                    None
                }
            }
        }
    }
}

/// Spawns a dedicated 250 Hz XInput polling thread for `user_index`, forwarding delta
/// [`InputEvent::GamepadInput`] events to `tx` until `stop` is set or `tx` closes.
pub fn spawn_gamepad_poller(
    user_index: u32,
    tx: mpsc::UnboundedSender<InputEvent>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut poller = GamepadPoller::with_xinput(user_index);
        while !stop.load(Ordering::Relaxed) {
            if let Some(state) = poller.poll_delta() {
                if tx.send(InputEvent::GamepadInput(state)).is_err() {
                    break;
                }
            }
            std::thread::sleep(GAMEPAD_POLL_INTERVAL);
        }
    })
}
