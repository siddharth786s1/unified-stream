use std::sync::{Arc, Mutex};

use core_input::{
    ClipboardBackend, ClipboardWatcher, GamepadState, InputDispatcher, InputError, InputEvent,
    InputSink, MouseButton, ScanCode,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedAction {
    KeyDown(ScanCode),
    KeyUp(ScanCode),
    MouseMoveRelative { dx: i32, dy: i32 },
    MouseDown(MouseButton),
    MouseUp(MouseButton),
    MouseWheel { delta_x: i32, delta_y: i32 },
    Gamepad(GamepadState),
}

#[derive(Clone, Default)]
struct MockInputSink {
    actions: Arc<Mutex<Vec<RecordedAction>>>,
}

impl MockInputSink {
    fn snapshot(&self) -> Vec<RecordedAction> {
        self.actions.lock().expect("mock lock").clone()
    }
}

impl InputSink for MockInputSink {
    fn send_key(&mut self, scan_code: ScanCode, down: bool) -> Result<(), InputError> {
        let action = if down {
            RecordedAction::KeyDown(scan_code)
        } else {
            RecordedAction::KeyUp(scan_code)
        };
        self.actions.lock().expect("mock lock").push(action);
        Ok(())
    }

    fn send_mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), InputError> {
        self.actions
            .lock()
            .expect("mock lock")
            .push(RecordedAction::MouseMoveRelative { dx, dy });
        Ok(())
    }

    fn send_mouse_button(&mut self, button: MouseButton, down: bool) -> Result<(), InputError> {
        let action = if down {
            RecordedAction::MouseDown(button)
        } else {
            RecordedAction::MouseUp(button)
        };
        self.actions.lock().expect("mock lock").push(action);
        Ok(())
    }

    fn send_mouse_wheel(&mut self, delta_x: i32, delta_y: i32) -> Result<(), InputError> {
        self.actions
            .lock()
            .expect("mock lock")
            .push(RecordedAction::MouseWheel { delta_x, delta_y });
        Ok(())
    }

    fn send_gamepad(&mut self, state: GamepadState) -> Result<(), InputError> {
        self.actions
            .lock()
            .expect("mock lock")
            .push(RecordedAction::Gamepad(state));
        Ok(())
    }
}

struct MockClipboard {
    text: Arc<Mutex<String>>,
}

impl ClipboardBackend for MockClipboard {
    fn get_text(&mut self) -> Result<String, InputError> {
        Ok(self.text.lock().expect("clipboard lock").clone())
    }

    fn set_text(&mut self, text: &str) -> Result<(), InputError> {
        *self.text.lock().expect("clipboard lock") = text.to_owned();
        Ok(())
    }
}

#[test]
fn drop_releases_held_keys_mouse_and_gamepad() {
    let sink = MockInputSink::default();
    let observer = sink.clone();

    {
        let mut dispatcher = InputDispatcher::new(Box::new(sink), true);
        dispatcher
            .apply_event(InputEvent::KeyDown(ScanCode(0x11)))
            .expect("key down");
        dispatcher
            .apply_event(InputEvent::MouseDown(MouseButton::Left))
            .expect("mouse down");
        dispatcher
            .apply_event(InputEvent::GamepadInput(GamepadState {
                left_trigger: 255,
                ..Default::default()
            }))
            .expect("gamepad input");
    }

    let recorded = observer.snapshot();
    assert!(
        recorded.contains(&RecordedAction::KeyUp(ScanCode(0x11))),
        "expected KeyUp(0x11) on drop, got {recorded:?}"
    );
    assert!(
        recorded.contains(&RecordedAction::MouseUp(MouseButton::Left)),
        "expected MouseUp(Left) on drop, got {recorded:?}"
    );
    assert_eq!(
        recorded.last(),
        Some(&RecordedAction::Gamepad(GamepadState::default())),
        "expected neutral zeroed gamepad state on drop, got {recorded:?}"
    );
}

#[test]
fn relative_mouse_and_wheel_forwarded() {
    let sink = MockInputSink::default();
    let observer = sink.clone();

    let mut dispatcher = InputDispatcher::new(Box::new(sink), true);
    dispatcher
        .apply_event(InputEvent::MouseMoveRelative { dx: 15, dy: -8 })
        .expect("relative move");
    dispatcher
        .apply_event(InputEvent::MouseWheel {
            delta_x: 0,
            delta_y: 120,
        })
        .expect("wheel");

    assert_eq!(
        observer.snapshot(),
        vec![
            RecordedAction::MouseMoveRelative { dx: 15, dy: -8 },
            RecordedAction::MouseWheel {
                delta_x: 0,
                delta_y: 120
            },
        ]
    );
}

#[test]
fn manual_release_all_is_idempotent_with_drop() {
    let sink = MockInputSink::default();
    let observer = sink.clone();

    {
        let mut dispatcher = InputDispatcher::new(Box::new(sink), true);
        dispatcher
            .apply_event(InputEvent::KeyDown(ScanCode(0x1E)))
            .expect("key down");
        dispatcher
            .apply_event(InputEvent::MouseDown(MouseButton::Right))
            .expect("mouse down");
        dispatcher.release_all();
    }

    let recorded = observer.snapshot();
    let key_ups = recorded
        .iter()
        .filter(|a| **a == RecordedAction::KeyUp(ScanCode(0x1E)))
        .count();
    let mouse_ups = recorded
        .iter()
        .filter(|a| **a == RecordedAction::MouseUp(MouseButton::Right))
        .count();
    assert_eq!(key_ups, 1);
    assert_eq!(mouse_ups, 1);
}

#[test]
fn released_keys_are_not_re_released_on_drop() {
    let sink = MockInputSink::default();
    let observer = sink.clone();

    {
        let mut dispatcher = InputDispatcher::new(Box::new(sink), true);
        dispatcher
            .apply_event(InputEvent::KeyDown(ScanCode(0x11)))
            .expect("key down");
        dispatcher
            .apply_event(InputEvent::KeyUp(ScanCode(0x11)))
            .expect("key up");
        dispatcher
            .apply_event(InputEvent::MouseDown(MouseButton::Left))
            .expect("mouse down");
        dispatcher
            .apply_event(InputEvent::MouseUp(MouseButton::Left))
            .expect("mouse up");
    }

    assert_eq!(
        observer.snapshot(),
        vec![
            RecordedAction::KeyDown(ScanCode(0x11)),
            RecordedAction::KeyUp(ScanCode(0x11)),
            RecordedAction::MouseDown(MouseButton::Left),
            RecordedAction::MouseUp(MouseButton::Left),
        ]
    );
}

#[test]
fn gamepad_disabled_rejects_gamepad_input_and_skips_reset() {
    let sink = MockInputSink::default();
    let observer = sink.clone();

    {
        let mut dispatcher = InputDispatcher::new(Box::new(sink), false);
        let err = dispatcher
            .apply_event(InputEvent::GamepadInput(GamepadState {
                left_trigger: 200,
                ..Default::default()
            }))
            .expect_err("gamepad disabled should error");
        assert!(matches!(err, InputError::GamepadDisabled));
    }

    assert!(observer.snapshot().is_empty());
}

#[test]
fn clipboard_loop_prevention_does_not_echo_written_text() {
    let shared = Arc::new(Mutex::new(String::new()));
    let backend = MockClipboard {
        text: Arc::clone(&shared),
    };
    let mut watcher = ClipboardWatcher::with_backend(Box::new(backend));

    watcher
        .set_text("hello from client")
        .expect("set clipboard text");
    assert_eq!(watcher.poll_text_change(), None);

    *shared.lock().expect("clipboard lock") = "host copy".to_owned();
    assert_eq!(watcher.poll_text_change(), Some("host copy".to_owned()));
    assert_eq!(watcher.poll_text_change(), None);
}
