//! Windows Session 0 user-session spawning (`CreateProcessAsUserW`), desktop detection
//! (`OpenInputDesktop`), `SendSAS` (`sas.dll`), and secure `ProgramData` storage setup.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use core_protocol::PermissionFlags;
use windows::core::{BOOL, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, LocalFree, HANDLE, HLOCAL, STILL_ACTIVE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    DuplicateTokenEx, GetSecurityDescriptorDacl, SecurityImpersonation, SetTokenInformation,
    TokenPrimary, TokenSessionId, ACL, DACL_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_ALL_ACCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS,
    DESKTOP_READOBJECTS, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, STARTUPINFOW,
};

/// Restrictive SDDL for `%ProgramData%\UnifiedStream`: `LocalSystem` & `Administrators` full control.
const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Configuration passed when spawning `host-agent.exe` for an active 1:1 session.
#[derive(Debug, Clone)]
pub struct AgentSpawnConfig {
    pub agent_exe: PathBuf,
    pub session_pipe_name: String,
    pub desktop_name: String,
    pub peer_pubkey: [u8; 32],
    pub permissions: PermissionFlags,
}

/// Handle to a running `host-agent` worker process.
pub trait AgentHandle: Send + Sync {
    fn id(&self) -> u32;
    fn is_running(&mut self) -> bool;
    fn terminate(&mut self);
}

/// Strategy for spawning `host-agent` in the interactive user session (or mock in tests).
pub trait AgentSpawner: Send + Sync {
    fn spawn(&self, config: &AgentSpawnConfig) -> Result<Box<dyn AgentHandle>>;
}

/// Strategy for invoking Windows Secure Attention Sequence (`Ctrl+Alt+Del`).
pub trait SasInvoker: Send + Sync {
    fn send_sas(&self) -> Result<()>;
}

/// Production `SendSAS` invoker loading `sas.dll` dynamically.
#[derive(Debug, Default)]
pub struct Win32SasInvoker;

impl SasInvoker for Win32SasInvoker {
    fn send_sas(&self) -> Result<()> {
        invoke_send_sas(false)
    }
}

/// Invokes `SendSAS(as_user)` from `sas.dll`.
pub fn invoke_send_sas(as_user: bool) -> Result<()> {
    let dll_name: Vec<u16> = "sas.dll\0".encode_utf16().collect();
    // SAFETY: `dll_name` is NUL-terminated UTF-16.
    let module =
        unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }.context("failed to load sas.dll")?;

    struct ModuleGuard(windows::Win32::Foundation::HMODULE);
    impl Drop for ModuleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `LoadLibraryW`.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
    let _guard = ModuleGuard(module);

    // SAFETY: `"SendSAS"` is a NUL-terminated ASCII symbol name.
    let proc = unsafe { GetProcAddress(module, PCSTR(c"SendSAS".as_ptr().cast::<u8>())) }
        .ok_or_else(|| anyhow!("SendSAS export not found in sas.dll"))?;

    // SAFETY: Windows `sas.dll!SendSAS` has signature `VOID WINAPI SendSAS(BOOL AsUser)`.
    let send_sas_fn: unsafe extern "system" fn(BOOL) = unsafe { std::mem::transmute(proc) };
    unsafe {
        send_sas_fn(BOOL::from(as_user));
    }
    Ok(())
}

/// Returns the default `ProgramData\UnifiedStream` directory.
pub fn default_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("UnifiedStream")
}

/// Ensures `path` exists and, when `apply_acl` is `true` (service mode), applies a restrictive
/// DACL limiting access to `LocalSystem` and `Administrators`.
pub fn ensure_secure_data_dir(path: &Path, apply_acl: bool) -> io::Result<()> {
    fs::create_dir_all(path)?;
    if !apply_acl {
        return Ok(());
    }

    let sddl_wide: Vec<u16> = DATA_DIR_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `sd` is freed via `LocalFree` on drop.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| io::Error::other(format!("SDDL parse failed: {e}")))?;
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

    let mut dacl_present = BOOL::from(false);
    let mut dacl_defaulted = BOOL::from(false);
    let mut dacl: *mut ACL = std::ptr::null_mut();

    // SAFETY: `sd` is a valid security descriptor allocated above.
    unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
            .map_err(|e| io::Error::other(format!("GetSecurityDescriptorDacl failed: {e}")))?;
    }

    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `path_wide` is NUL-terminated UTF-16 and `dacl` points into `sd`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            PWSTR(path_wide.as_mut_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    };
    if status.0 != 0 {
        return Err(io::Error::other(format!(
            "SetNamedSecurityInfoW failed with WIN32_ERROR({})",
            status.0
        )));
    }
    Ok(())
}

/// Returns the active physical console session ID if one is attached.
pub fn active_console_session_id() -> Option<u32> {
    // SAFETY: `WTSGetActiveConsoleSessionId` has no preconditions.
    let id = unsafe { WTSGetActiveConsoleSessionId() };
    if id == 0xFFFF_FFFF {
        None
    } else {
        Some(id)
    }
}

/// Detects the current interactive input desktop name (`"Default"`, `"Winlogon"`, etc.).
/// Falls back to `"Default"` if `OpenInputDesktop` cannot be queried.
pub fn detect_input_desktop() -> String {
    // SAFETY: `OpenInputDesktop` takes primitive flags and returns a handle closed below.
    let Ok(hdesk) =
        (unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) })
    else {
        return "Default".to_owned();
    };

    let mut buf = [0u16; 128];
    let mut needed = 0u32;
    // SAFETY: `hdesk` is a valid desktop handle and `buf` is sized in bytes.
    let ok = unsafe {
        GetUserObjectInformationW(
            HANDLE(hdesk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            (buf.len() * size_of::<u16>()) as u32,
            Some(&mut needed),
        )
    };
    // SAFETY: `hdesk` was opened by `OpenInputDesktop`.
    unsafe {
        let _ = CloseDesktop(hdesk);
    }

    if ok.is_err() {
        return "Default".to_owned();
    }

    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let name = String::from_utf16_lossy(&buf[..len]);
    if name.is_empty() {
        "Default".to_owned()
    } else {
        name
    }
}

/// Production spawner that launches `host-agent.exe` into the active console user session via
/// `CreateProcessAsUserW` (or falls back to `std::process::Command` in `--console` dev mode).
#[derive(Debug, Clone)]
pub struct WindowsAgentSpawner {
    console_mode: bool,
}

impl WindowsAgentSpawner {
    pub fn new(console_mode: bool) -> Self {
        Self { console_mode }
    }
}

impl AgentSpawner for WindowsAgentSpawner {
    fn spawn(&self, config: &AgentSpawnConfig) -> Result<Box<dyn AgentHandle>> {
        if self.console_mode {
            return spawn_console_child(config);
        }

        match spawn_in_active_session(config) {
            Ok(handle) => Ok(handle),
            Err(err) => Err(err),
        }
    }
}

fn spawn_console_child(config: &AgentSpawnConfig) -> Result<Box<dyn AgentHandle>> {
    let child = Command::new(&config.agent_exe)
        .arg("--pipe")
        .arg(&config.session_pipe_name)
        .arg("--desktop")
        .arg(&config.desktop_name)
        .arg("--permissions")
        .arg(config.permissions.bits().to_string())
        .spawn()
        .with_context(|| format!("failed to spawn {}", config.agent_exe.display()))?;
    Ok(Box::new(StdChildHandle(child)))
}

struct StdChildHandle(std::process::Child);

impl AgentHandle for StdChildHandle {
    fn id(&self) -> u32 {
        self.0.id()
    }

    fn is_running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    fn terminate(&mut self) {
        for _ in 0..25 {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Win32ProcessHandle {
    handle: HANDLE,
    pid: u32,
    terminated: bool,
}

// SAFETY: Win32 process `HANDLE`s can be safely transferred and waited/terminated across threads.
unsafe impl Send for Win32ProcessHandle {}
// SAFETY: Methods take `&mut self` for mutation/termination.
unsafe impl Sync for Win32ProcessHandle {}

impl AgentHandle for Win32ProcessHandle {
    fn id(&self) -> u32 {
        self.pid
    }

    fn is_running(&mut self) -> bool {
        if self.terminated {
            return false;
        }
        let mut code = 0u32;
        // SAFETY: `self.handle` is a valid process handle until `Drop`.
        let ok = unsafe { GetExitCodeProcess(self.handle, &mut code) };
        ok.is_ok() && code == STILL_ACTIVE.0 as u32
    }

    fn terminate(&mut self) {
        if !self.terminated {
            self.terminated = true;
            // SAFETY: `self.handle` is a valid process handle. Give host-agent a brief window
            // to observe pipe EOF and run `InputDispatcher::release_all()` before forcing exit.
            unsafe {
                if WaitForSingleObject(self.handle, 500) != WAIT_OBJECT_0 {
                    let _ = TerminateProcess(self.handle, 0);
                    let _ = WaitForSingleObject(self.handle, 1000);
                }
            }
        }
    }
}

impl Drop for Win32ProcessHandle {
    fn drop(&mut self) {
        self.terminate();
        // SAFETY: `self.handle` is owned by `Win32ProcessHandle`.
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn spawn_in_active_session(config: &AgentSpawnConfig) -> Result<Box<dyn AgentHandle>> {
    let session_id = active_console_session_id()
        .ok_or_else(|| anyhow!("no active console session available"))?;

    let is_winlogon = config.desktop_name.eq_ignore_ascii_case("Winlogon");
    let mut source_token = HANDLE::default();
    let mut adjust_session_id = false;

    if is_winlogon {
        // `winsta0\Winlogon` has a LocalSystem-only DACL; duplicate the service's own
        // LocalSystem token and target `session_id` via `TokenSessionId`.
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `source_token` is closed by `_source_guard`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut source_token) }
            .context("OpenProcessToken failed for Winlogon spawn")?;
        adjust_session_id = true;
    } else {
        // SAFETY: `WTSQueryUserToken` writes a valid token handle on success.
        if let Err(wts_err) = unsafe { WTSQueryUserToken(session_id, &mut source_token) } {
            return Err(anyhow!(
                "WTSQueryUserToken failed for session {session_id}: {wts_err}"
            ));
        }
    }
    let _source_guard = HandleGuard(source_token);

    let mut primary_token = HANDLE::default();
    // SAFETY: `source_token` is valid; `primary_token` is closed by `_primary_guard`.
    unsafe {
        DuplicateTokenEx(
            source_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        )
    }
    .context("DuplicateTokenEx failed")?;
    let _primary_guard = HandleGuard(primary_token);

    if adjust_session_id {
        // SAFETY: `primary_token` is a valid primary token and `session_id` is a `u32`.
        unsafe {
            SetTokenInformation(
                primary_token,
                TokenSessionId,
                (&session_id as *const u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        }
        .with_context(|| format!("SetTokenInformation(TokenSessionId={session_id}) failed"))?;
    }

    let mut env_block: *mut c_void = std::ptr::null_mut();
    // SAFETY: `primary_token` is a valid primary token.
    unsafe { CreateEnvironmentBlock(&mut env_block, Some(primary_token), false) }
        .context("CreateEnvironmentBlock failed")?;

    struct EnvGuard(*const c_void);
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `CreateEnvironmentBlock`.
                unsafe {
                    let _ = DestroyEnvironmentBlock(self.0);
                }
            }
        }
    }
    let _env_guard = EnvGuard(env_block);

    let mut desktop_wide: Vec<u16> = format!("winsta0\\{}", config.desktop_name)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let cmd_line = format!(
        "\"{}\" --pipe \"{}\" --desktop \"{}\" --permissions {}",
        config.agent_exe.display(),
        config.session_pipe_name,
        config.desktop_name,
        config.permissions.bits()
    );
    let mut cmd_wide: Vec<u16> = cmd_line.encode_utf16().chain(std::iter::once(0)).collect();

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    // SAFETY: All pointers (`primary_token`, `cmd_wide`, `env_block`, `si`, `pi`) are valid for the call.
    let res = unsafe {
        CreateProcessAsUserW(
            Some(primary_token),
            None,
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            Some(env_block),
            None,
            &si,
            &mut pi,
        )
    };
    if let Err(err) = res {
        let last = unsafe { GetLastError() };
        return Err(anyhow!("CreateProcessAsUserW failed: {err} ({last:?})"));
    }

    // SAFETY: `pi.hThread` is not needed and must be closed immediately.
    unsafe {
        let _ = CloseHandle(pi.hThread);
    }

    Ok(Box::new(Win32ProcessHandle {
        handle: pi.hProcess,
        pid: pi.dwProcessId,
        terminated: false,
    }))
}
