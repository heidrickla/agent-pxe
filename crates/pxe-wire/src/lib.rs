//! The loader document format and loader event format, shared by server and loader.
//!
//! `no_std` with `alloc`, so the UEFI loader parses with the same code the server renders with.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod doc;
pub mod event;
pub mod frame;
pub mod location;
pub mod route;
pub mod sha256;
