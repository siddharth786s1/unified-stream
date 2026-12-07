//! Session 0 Windows Service (`UnifiedStreamHost`), Named Pipe IPC server,
//! `Winlogon`/`SendSAS` desktop transition handling, and on-demand `host-agent` lifecycle.

pub mod ipc_server;
pub mod service_loop;
pub mod session_mgr;
