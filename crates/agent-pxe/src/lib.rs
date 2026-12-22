//! The agent-pxe server's parts: configuration, the event log, the proxyDHCP listener, the
//! served content and, on Linux, the per-interface listeners.

pub mod admission;
pub mod config;
pub mod content;
pub mod dhcp;
pub mod events;
pub mod firewall;
pub mod host;
pub mod selfcheck;
#[cfg(target_os = "linux")]
pub mod serve;
#[cfg(target_os = "linux")]
pub mod setup;
