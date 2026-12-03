//! TFTP codec, a sans-IO transfer state machine and the UDP server loop (RFC 1350, 2347, 2348,
//! 2349, 7440). Read-only.

pub mod codec;
pub mod server;
pub mod transfer;

pub use codec::{ErrorCode, Packet, ParseError, Request};
pub use server::{Admission, EventSink, Server, Spawner, TftpEvent, admit_all, spawn_thread};
pub use transfer::{Action, Config, ConfigError, Overrun, Source, Transfer, bounded};
