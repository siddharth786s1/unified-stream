#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--stream-session") {
        std::process::exit(desktop_ui_lib::run_stream_session_child());
    }
    desktop_ui_lib::run();
}
