//! Client streaming session, hardware decode/render loop, and controller polling.

pub mod controller_poll;
pub mod session;

pub use controller_poll::{
    spawn_gamepad_poller, GamepadPoller, GamepadSource, XInputGamepadSource,
};
pub use session::{
    ClientAuth, ClientCommand, ClientError, ClientSession, FrameDecoder, FramePresenter,
    HotkeyTracker, SessionStats, StreamConfig,
};
