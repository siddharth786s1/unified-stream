//! Bounded, ACL-restricted Named Pipe IPC server (`\\.\pipe\UnifiedStreamIpc`).

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::sync::Mutex;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

use crate::service_loop::HostServiceLoop;

/// Default production Named Pipe path for `host-service` IPC.
pub const DEFAULT_IPC_PIPE_NAME: &str = r"\\.\pipe\UnifiedStreamIpc";

/// Maximum permitted IPC message payload size (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Restrictive SDDL granting full access only to `LocalSystem` (`SY`) and `Administrators` (`BA`).
const ADMIN_ONLY_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Commands accepted over the `UnifiedStreamIpc` Named Pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcMessage {
    /// Queries current host Peer ID, active session status, desktop name, and auth configuration.
    GetStatus,
    /// Updates or clears the temporary pairing PIN on the long-lived `AuthPolicy`.
    SetPin { pin: Option<String> },
    /// Invokes Windows `SendSAS` (`Ctrl+Alt+Del`) via `sas.dll`.
    TriggerSas,
    /// Gracefully terminates any active 1:1 session and returns to zero-idle state.
    DisconnectActiveSession,
    /// Notifies `host-service` that the interactive input desktop changed (e.g. `Default` <-> `Winlogon`).
    DesktopChanged { desktop: String },
}

/// Responses returned over the `UnifiedStreamIpc` Named Pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Status {
        peer_id: String,
        session_active: bool,
        active_peer_pubkey: Option<[u8; 32]>,
        active_desktop: String,
        has_pin_or_password: bool,
        totp_enabled: bool,
    },
    Ok,
    Error {
        message: String,
    },
}

/// Errors returned by Named Pipe IPC framing or transport.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("IPC frame size {0} exceeds max {MAX_IPC_FRAME_BYTES} bytes or is zero")]
    InvalidFrameSize(usize),

    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Windows security descriptor error: {0}")]
    Security(String),
}

/// Encodes a serializable IPC message or response as `[u32 LE len][JSON bytes]`.
pub fn encode_ipc_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let json = serde_json::to_vec(value)?;
    if json.is_empty() || json.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::InvalidFrameSize(json.len()));
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

/// Reads a single bounded `[u32 LE len][JSON bytes]` frame from an async reader.
pub async fn read_ipc_frame<R, T>(reader: &mut R) -> Result<T, IpcError>
where
    R: AsyncReadExt + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::InvalidFrameSize(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Writes a single bounded IPC frame and flushes the stream.
pub async fn write_ipc_frame<W, T>(writer: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let frame = encode_ipc_frame(value)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Sends a single [`IpcMessage`] request to `pipe_name` and awaits [`IpcResponse`].
pub async fn send_ipc_request(pipe_name: &str, msg: &IpcMessage) -> Result<IpcResponse, IpcError> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0u32;
    let mut client = loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => break c,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(err) => return Err(err.into()),
        }
    };
    write_ipc_frame(&mut client, msg).await?;
    read_ipc_frame(&mut client).await
}

/// Named Pipe IPC server accepting bounded `IpcMessage` requests.
pub struct IpcServer {
    pipe_name: String,
    restrict_to_admins: bool,
    first_server: Option<NamedPipeServer>,
}

impl IpcServer {
    /// Creates and binds the first Named Pipe instance for `pipe_name`.
    ///
    /// When `restrict_to_admins` is `true` (Windows Service mode), the pipe DACL restricts access
    /// to `LocalSystem` and `Administrators`.
    pub fn bind(pipe_name: impl Into<String>, restrict_to_admins: bool) -> Result<Self, IpcError> {
        let pipe_name = pipe_name.into();
        let first_server = create_pipe_instance(&pipe_name, true, restrict_to_admins)?;
        Ok(Self {
            pipe_name,
            restrict_to_admins,
            first_server: Some(first_server),
        })
    }

    /// Serves IPC requests in a loop, dispatching each message to `service`.
    pub async fn serve_once_loop(mut self, service: Arc<Mutex<HostServiceLoop>>) {
        loop {
            let server = match self.first_server.take() {
                Some(s) => s,
                None => match create_pipe_instance(&self.pipe_name, false, self.restrict_to_admins)
                {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };

            if server.connect().await.is_err() {
                continue;
            }

            // Pre-create the next pipe instance before spawning so back-to-back clients
            // always have a listening instance ready.
            if self.first_server.is_none() {
                if let Ok(next) =
                    create_pipe_instance(&self.pipe_name, false, self.restrict_to_admins)
                {
                    self.first_server = Some(next);
                }
            }

            let svc = Arc::clone(&service);
            tokio::spawn(async move {
                handle_ipc_client(server, svc).await;
            });
        }
    }
}

async fn handle_ipc_client(mut pipe: NamedPipeServer, service: Arc<Mutex<HostServiceLoop>>) {
    let Ok(msg) = read_ipc_frame::<_, IpcMessage>(&mut pipe).await else {
        return;
    };
    let resp = {
        let mut guard = service.lock().await;
        guard.handle_ipc(msg)
    };
    let _ = write_ipc_frame(&mut pipe, &resp).await;
}

fn create_pipe_instance(
    pipe_name: &str,
    first: bool,
    restrict_to_admins: bool,
) -> Result<NamedPipeServer, IpcError> {
    let sddl = restrict_to_admins.then_some(ADMIN_ONLY_PIPE_SDDL);
    create_restricted_pipe_server(pipe_name, first, sddl)
}

/// Creates a Named Pipe server with `reject_remote_clients(true)` and an optional SDDL DACL.
pub(crate) fn create_restricted_pipe_server(
    pipe_name: &str,
    first: bool,
    sddl: Option<&str>,
) -> Result<NamedPipeServer, IpcError> {
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first);
    opts.reject_remote_clients(true);

    let Some(sddl) = sddl else {
        return Ok(opts.create(pipe_name)?);
    };

    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `sd` is freed via `LocalFree` after pipe creation.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|err| IpcError::Security(err.to_string()))?;
    }

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                // SAFETY: `self.0.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0 .0)));
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` and `sd` for the duration of `create_with_security_attributes_raw`.
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )?
    };
    Ok(server)
}
