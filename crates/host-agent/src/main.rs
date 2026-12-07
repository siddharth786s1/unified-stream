//! `host-agent` on-demand user-session worker spawned by `host-service` ONLY during
//! an active 1:1 session, exiting immediately on disconnect (zero idle overhead).

mod streamer;

use anyhow::{bail, Result};
use core_protocol::PermissionFlags;
use streamer::run_session_streamer;
use windows::core::PCWSTR;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, OpenDesktopW, SetThreadDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS,
};

struct AgentArgs {
    pipe_name: String,
    desktop_name: String,
    permissions: PermissionFlags,
}

impl AgentArgs {
    fn parse() -> Result<Self> {
        let mut args = std::env::args().skip(1);
        let mut pipe_name = None;
        let mut desktop_name = "Default".to_owned();
        let mut permissions = PermissionFlags::NONE;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--pipe" => pipe_name = args.next(),
                "--desktop" => {
                    if let Some(d) = args.next() {
                        desktop_name = d;
                    }
                }
                "--permissions" => {
                    if let Some(bits_str) = args.next() {
                        if let Ok(bits) = bits_str.parse::<u32>() {
                            permissions = PermissionFlags::from_bits_truncate(bits);
                        }
                    }
                }
                _ => {}
            }
        }

        let Some(pipe_name) = pipe_name else {
            bail!("host-agent must be launched by host-service with --pipe <name>");
        };

        Ok(Self {
            pipe_name,
            desktop_name,
            permissions,
        })
    }
}

fn attach_to_desktop(desktop_name: &str) {
    let wide: Vec<u16> = desktop_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    if let Ok(hdesk) = unsafe {
        OpenDesktopW(
            PCWSTR(wide.as_ptr()),
            DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(0x0002 | 0x0001).0,
        )
    } {
        // SAFETY: `hdesk` is a valid desktop handle.
        unsafe {
            let _ = SetThreadDesktop(hdesk);
            let _ = CloseDesktop(hdesk);
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = AgentArgs::parse()?;
    attach_to_desktop(&args.desktop_name);
    run_session_streamer(&args.pipe_name, args.permissions).await
}
