//! BOOTP/DHCP codec, PXE and RFC 4578 options, and the proxyDHCP decision function.
//!
//! Everything here is pure: bytes in, values out. Parsing never panics; malformed input is an
//! error value.

pub mod codec;
pub mod decide;
pub mod opt;

pub use codec::{BuildError, Options, Packet, ParseError, build, parse};
pub use decide::{
    Arrival, ClientClass, ClientFacts, Decision, IgnoreReason, Step, Verdict, decide,
};
