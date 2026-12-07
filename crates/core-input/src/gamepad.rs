//! Virtual Xbox 360 gamepad emulation via `ViGEmBus`.

use serde::{Deserialize, Serialize};
use vigem_client::{Client, TargetId, XButtons, XGamepad, Xbox360Wired};

use crate::InputError;

/// Neutral or active Xbox 360 gamepad state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamepadState {
    pub buttons: u16,
    pub left_trigger: u8,
    pub right_trigger: u8,
    pub thumb_lx: i16,
    pub thumb_ly: i16,
    pub thumb_rx: i16,
    pub thumb_ry: i16,
}

impl GamepadState {
    /// Returns the neutral zeroed gamepad state (all buttons released, axes/triggers centered).
    pub const fn neutral() -> Self {
        Self {
            buttons: 0,
            left_trigger: 0,
            right_trigger: 0,
            thumb_lx: 0,
            thumb_ly: 0,
            thumb_rx: 0,
            thumb_ry: 0,
        }
    }
}

/// Abstract gamepad output sink so unit tests can run without `ViGEmBus` installed.
pub trait GamepadSink: Send {
    /// Applies a full Xbox 360 gamepad report.
    fn update(&mut self, state: GamepadState) -> Result<(), InputError>;
}

/// Virtual Xbox 360 controller backed by the `ViGEmBus` kernel driver.
pub struct VigemGamepadSink {
    target: Xbox360Wired<Client>,
}

impl std::fmt::Debug for VigemGamepadSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VigemGamepadSink").finish_non_exhaustive()
    }
}

impl VigemGamepadSink {
    /// Connects to `ViGEmBus` and plugs in a virtual wired Xbox 360 controller.
    ///
    /// Returns [`InputError::DriverUnavailable`] if `ViGEmBus` is not installed or
    /// cannot be opened.
    pub fn connect() -> Result<Self, InputError> {
        let client = Client::connect().map_err(|err| {
            InputError::DriverUnavailable(format!("ViGEmBus connect failed: {err}"))
        })?;
        let mut target = Xbox360Wired::new(client, TargetId::XBOX360_WIRED);
        target.plugin().map_err(|err| {
            InputError::DriverUnavailable(format!("ViGEmBus plugin failed: {err}"))
        })?;
        target.wait_ready().map_err(|err| {
            InputError::DriverUnavailable(format!("ViGEmBus wait_ready failed: {err}"))
        })?;
        Ok(Self { target })
    }
}

impl GamepadSink for VigemGamepadSink {
    fn update(&mut self, state: GamepadState) -> Result<(), InputError> {
        let report = XGamepad {
            buttons: XButtons::from(state.buttons),
            left_trigger: state.left_trigger,
            right_trigger: state.right_trigger,
            thumb_lx: state.thumb_lx,
            thumb_ly: state.thumb_ly,
            thumb_rx: state.thumb_rx,
            thumb_ry: state.thumb_ry,
        };
        self.target
            .update(&report)
            .map_err(|err| InputError::OsInputFailed(format!("ViGEmBus update failed: {err}")))
    }
}
