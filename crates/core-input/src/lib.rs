//! Keyboard/mouse `SendInput`, `ViGEmBus` gamepad emulation, held-input safety reset,
//! and loop-prevented UTF-8 clipboard sync.

pub mod clipboard;
pub mod gamepad;
pub mod keyboard_mouse;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use clipboard::{ArboardClipboard, ClipboardBackend, ClipboardWatcher};
pub use gamepad::{GamepadSink, GamepadState, VigemGamepadSink};
pub use keyboard_mouse::{MouseButton, ScanCode, Win32KeyboardMouseSink};

/// Errors returned by input injection, virtual gamepad, or clipboard operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InputError {
    /// Virtual gamepad driver (`ViGEmBus`) is not installed or unavailable.
    #[error("input driver unavailable: {0}")]
    DriverUnavailable(String),

    /// Gamepad input was received while gamepad injection is disabled for this session.
    #[error("gamepad input is disabled for this session")]
    GamepadDisabled,

    /// OS-level input injection (`SendInput` or `ViGEmBus` report update) failed.
    #[error("OS input injection failed: {0}")]
    OsInputFailed(String),

    /// OS clipboard access failed.
    #[error("clipboard error: {0}")]
    ClipboardError(String),
}

/// Normalized input event dispatched from remote client to host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputEvent {
    KeyDown(ScanCode),
    KeyUp(ScanCode),
    MouseMoveRelative { dx: i32, dy: i32 },
    MouseDown(MouseButton),
    MouseUp(MouseButton),
    MouseWheel { delta_x: i32, delta_y: i32 },
    GamepadInput(GamepadState),
}

/// Abstract input injection sink for deterministic testing without OS side effects.
pub trait InputSink: Send {
    /// Injects a keyboard scan-code press (`down = true`) or release (`down = false`).
    fn send_key(&mut self, scan_code: ScanCode, down: bool) -> Result<(), InputError>;

    /// Injects relative mouse cursor motion.
    fn send_mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), InputError>;

    /// Injects a mouse button press (`down = true`) or release (`down = false`).
    fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), InputError>;

    /// Injects mouse wheel deltas.
    fn send_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), InputError>;

    /// Applies an Xbox 360 gamepad state report.
    fn send_gamepad(&mut self, state: GamepadState) -> Result<(), InputError>;
}

/// Production [`InputSink`] combining Win32 `SendInput` and an optional [`GamepadSink`].
pub struct WindowsInputSink {
    kb_mouse: Win32KeyboardMouseSink,
    gamepad: Option<Box<dyn GamepadSink>>,
}

impl std::fmt::Debug for WindowsInputSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsInputSink")
            .field("has_gamepad", &self.gamepad.is_some())
            .finish_non_exhaustive()
    }
}

impl WindowsInputSink {
    /// Creates a [`WindowsInputSink`] with an optional gamepad backend.
    pub fn new(gamepad: Option<Box<dyn GamepadSink>>) -> Self {
        Self {
            kb_mouse: Win32KeyboardMouseSink::new(),
            gamepad,
        }
    }

    /// Attempts to connect `ViGEmBus` for gamepad emulation; if `ViGEmBus` is not installed,
    /// continues with keyboard/mouse enabled and returns the driver status.
    pub fn with_optional_vigem() -> (Self, Option<InputError>) {
        match VigemGamepadSink::connect() {
            Ok(sink) => (Self::new(Some(Box::new(sink))), None),
            Err(err) => (Self::new(None), Some(err)),
        }
    }
}

impl InputSink for WindowsInputSink {
    fn send_key(&mut self, scan_code: ScanCode, down: bool) -> Result<(), InputError> {
        self.kb_mouse.send_key(scan_code, down)
    }

    fn send_mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), InputError> {
        self.kb_mouse.send_mouse_move_relative(dx, dy)
    }

    fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), InputError> {
        self.kb_mouse.send_mouse_button(button, down)
    }

    fn send_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), InputError> {
        self.kb_mouse.send_mouse_wheel(delta_x, delta_y)
    }

    fn send_gamepad(&mut self, state: GamepadState) -> Result<(), InputError> {
        match self.gamepad.as_mut() {
            Some(gp) => gp.update(state),
            None => Err(InputError::DriverUnavailable(
                "ViGEmBus virtual gamepad is not attached".to_owned(),
            )),
        }
    }
}

/// Stateful input dispatcher that tracks held keys, mouse buttons, and gamepad activity,
/// automatically releasing all held inputs on [`release_all`](Self::release_all) and [`Drop`].
pub struct InputDispatcher {
    sink: Box<dyn InputSink>,
    gamepad_enabled: bool,
    pressed_keys: BTreeSet<ScanCode>,
    pressed_mouse_buttons: BTreeSet<MouseButton>,
    gamepad_dirty: bool,
}

impl std::fmt::Debug for InputDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputDispatcher")
            .field("gamepad_enabled", &self.gamepad_enabled)
            .field("pressed_keys", &self.pressed_keys)
            .field("pressed_mouse_buttons", &self.pressed_mouse_buttons)
            .field("gamepad_dirty", &self.gamepad_dirty)
            .finish_non_exhaustive()
    }
}

impl InputDispatcher {
    /// Creates a new [`InputDispatcher`] wrapping `sink`.
    pub fn new(sink: Box<dyn InputSink>, gamepad_enabled: bool) -> Self {
        Self {
            sink,
            gamepad_enabled,
            pressed_keys: BTreeSet::new(),
            pressed_mouse_buttons: BTreeSet::new(),
            gamepad_dirty: false,
        }
    }

    /// Dispatches a single [`InputEvent`] and updates held-input tracking.
    pub fn apply_event(&mut self, ev: InputEvent) -> Result<(), InputError> {
        match ev {
            InputEvent::KeyDown(sc) => {
                self.sink.send_key(sc, true)?;
                self.pressed_keys.insert(sc);
                Ok(())
            }
            InputEvent::KeyUp(sc) => {
                self.sink.send_key(sc, false)?;
                self.pressed_keys.remove(&sc);
                Ok(())
            }
            InputEvent::MouseMoveRelative { dx, dy } => self.sink.send_mouse_move_relative(dx, dy),
            InputEvent::MouseDown(btn) => {
                self.sink.send_mouse_button(btn, true)?;
                self.pressed_mouse_buttons.insert(btn);
                Ok(())
            }
            InputEvent::MouseUp(btn) => {
                self.sink.send_mouse_button(btn, false)?;
                self.pressed_mouse_buttons.remove(&btn);
                Ok(())
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                self.sink.send_mouse_wheel(delta_x, delta_y)
            }
            InputEvent::GamepadInput(state) => {
                if !self.gamepad_enabled {
                    return Err(InputError::GamepadDisabled);
                }
                self.sink.send_gamepad(state)?;
                self.gamepad_dirty = state != GamepadState::neutral();
                Ok(())
            }
        }
    }

    /// Releases all currently held keys, mouse buttons, and resets the virtual gamepad
    /// to neutral if it was non-neutral. Safe to call multiple times (idempotent).
    pub fn release_all(&mut self) {
        let keys: Vec<ScanCode> = self.pressed_keys.iter().copied().collect();
        self.pressed_keys.clear();
        for sc in keys {
            let _ = self.sink.send_key(sc, false);
        }

        let buttons: Vec<MouseButton> = self.pressed_mouse_buttons.iter().copied().collect();
        self.pressed_mouse_buttons.clear();
        for btn in buttons {
            let _ = self.sink.send_mouse_button(btn, false);
        }

        if self.gamepad_enabled && self.gamepad_dirty {
            self.gamepad_dirty = false;
            let _ = self.sink.send_gamepad(GamepadState::neutral());
        }
    }
}

impl Drop for InputDispatcher {
    fn drop(&mut self) {
        self.release_all();
    }
}
