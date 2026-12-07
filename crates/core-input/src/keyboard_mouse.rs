//! Keyboard and mouse input types and Win32 `SendInput` backend.

use std::mem::size_of;

use serde::{Deserialize, Serialize};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
    MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
};

use crate::InputError;

/// Hardware keyboard scan code (Set 1; high byte `0xE0` denotes an extended key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScanCode(pub u16);

/// Mouse button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// Win32 `SendInput` emitter for keyboard and mouse events.
#[derive(Debug, Default)]
pub struct Win32KeyboardMouseSink;

impl Win32KeyboardMouseSink {
    /// Creates a new Win32 `SendInput` keyboard/mouse sink.
    pub fn new() -> Self {
        Self
    }

    /// Injects a keyboard scan-code press or release via `SendInput`.
    pub fn send_key(&mut self, scan_code: ScanCode, down: bool) -> Result<(), InputError> {
        let mut flags = KEYEVENTF_SCANCODE;
        if !down {
            flags |= KEYEVENTF_KEYUP;
        }
        if scan_code.0 > 0xFF {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }

        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(0),
                    wScan: scan_code.0 & 0xFF,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        send_single_input(input)
    }

    /// Injects a relative mouse movement (`dx`, `dy`) via `SendInput`.
    pub fn send_mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), InputError> {
        if dx == 0 && dy == 0 {
            return Ok(());
        }
        let input = mouse_input(dx, dy, 0, MOUSEEVENTF_MOVE);
        send_single_input(input)
    }

    /// Injects a mouse button press or release via `SendInput`.
    pub fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), InputError> {
        let (flags, mouse_data) = match (button, down) {
            (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
            (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (MouseButton::X1, true) => (MOUSEEVENTF_XDOWN, 1),
            (MouseButton::X1, false) => (MOUSEEVENTF_XUP, 1),
            (MouseButton::X2, true) => (MOUSEEVENTF_XDOWN, 2),
            (MouseButton::X2, false) => (MOUSEEVENTF_XUP, 2),
        };
        send_single_input(mouse_input(0, 0, mouse_data, flags))
    }

    /// Injects vertical and/or horizontal mouse wheel scroll deltas via `SendInput`.
    pub fn send_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), InputError> {
        if delta_y != 0 {
            send_single_input(mouse_input(0, 0, delta_y as u32, MOUSEEVENTF_WHEEL))?;
        }
        if delta_x != 0 {
            send_single_input(mouse_input(0, 0, delta_x as u32, MOUSEEVENTF_HWHEEL))?;
        }
        Ok(())
    }
}

fn mouse_input(
    dx: i32,
    dy: i32,
    mouse_data: u32,
    flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS,
) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_single_input(input: INPUT) -> Result<(), InputError> {
    // SAFETY: `input` is a valid `INPUT` union initialized for keyboard or mouse dispatch,
    // and the slice has length 1 matching `size_of::<INPUT>()`.
    let inserted = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
    if inserted == 1 {
        Ok(())
    } else {
        let os_err = std::io::Error::last_os_error();
        Err(InputError::OsInputFailed(format!(
            "SendInput inserted {inserted} events: {os_err}"
        )))
    }
}
