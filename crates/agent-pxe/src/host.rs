//! What the server reads from the kernel at answer time: an interface's address, the
//! forwarding check, and the MAC behind a peer address. Behind a trait so the listeners can be
//! tested on loopback with a fixed host.

use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pxe_model::Mac;
use serde_json::json;

use crate::events::Events;

pub trait Host: Send + Sync {
    /// The interface's IPv4 address now.
    fn address(&self, interface: &str) -> Option<Ipv4Addr>;
    /// Passes when forwarding is off globally and on the interface.
    fn forwarding(&self, interface: &str) -> Result<(), String>;
    /// The MAC of `ip` in the neighbour table of `interface`, waiting until `by` at most;
    /// `None` when it is not known by then.
    fn neighbour(&self, ip: Ipv4Addr, interface: &str, by: Instant) -> Option<Mac>;
    /// As `neighbour`, from a read of the table begun after the call: what a caller about to
    /// refuse on `neighbour`'s answer asks before it does.
    fn neighbour_confirmed(&self, ip: Ipv4Addr, interface: &str, by: Instant) -> Option<Mac> {
        self.neighbour(ip, interface, by)
    }
}

/// How long a caller with no deadline of its own (a listener thread, content naming a
/// peer) lets a neighbour lookup wait on a miss.
pub const LOOKUP: Duration = Duration::from_millis(100);

/// `LOOKUP` from now.
pub fn soon() -> Instant {
    let now = Instant::now();
    now.checked_add(LOOKUP).unwrap_or(now)
}

/// The running kernel, in the server's network namespace, with one neighbour cache per
/// served interface (SPEC Answer-only list).
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct Kernel {
    neighbours: std::collections::HashMap<String, std::sync::Arc<pxe_net::NeighbourCache>>,
}

#[cfg(target_os = "linux")]
impl Kernel {
    /// The kernel with a neighbour cache started for each of `interfaces`.
    pub fn new<'a>(interfaces: impl IntoIterator<Item = &'a str>) -> Kernel {
        Kernel {
            neighbours: interfaces
                .into_iter()
                .map(|i| (i.to_owned(), pxe_net::NeighbourCache::kernel(i)))
                .collect(),
        }
    }
}

#[cfg(target_os = "linux")]
impl Host for Kernel {
    fn address(&self, interface: &str) -> Option<Ipv4Addr> {
        pxe_net::iface::ipv4_address(interface).ok().flatten()
    }

    fn forwarding(&self, interface: &str) -> Result<(), String> {
        pxe_net::Sysctls::system()
            .check_forwarding(interface)
            .map_err(|e| e.to_string())
    }

    fn neighbour(&self, ip: Ipv4Addr, interface: &str, by: Instant) -> Option<Mac> {
        self.neighbours.get(interface)?.lookup(ip, by)
    }

    fn neighbour_confirmed(&self, ip: Ipv4Addr, interface: &str, by: Instant) -> Option<Mac> {
        self.neighbours.get(interface)?.confirm(ip, by)
    }
}

/// One interface's multi-homing gate: before each answer it reads the address and the
/// forwarding check, and an event marks each change between refused and answering, so a fault
/// shows once rather than per packet.
#[derive(Debug)]
pub struct Gate {
    interface: String,
    fault: Mutex<Option<String>>,
}

impl Gate {
    pub fn new(interface: &str) -> Gate {
        Gate {
            interface: interface.to_owned(),
            fault: Mutex::new(None),
        }
    }

    /// The address to answer from, or `None` while the interface is refused.
    pub fn admit(&self, host: &dyn Host, events: &dyn Events) -> Option<Ipv4Addr> {
        let now = match (
            host.forwarding(&self.interface),
            host.address(&self.interface),
        ) {
            (Err(e), _) => Err(format!("forwarding check failed: {e}")),
            (Ok(()), None) => Err("the interface has no IPv4 address".to_owned()),
            (Ok(()), Some(addr)) => Ok(addr),
        };
        let mut fault = self.fault.lock().ok()?;
        match (&now, fault.as_deref()) {
            (Err(e), last) if last != Some(e.as_str()) => {
                events.emit(
                    "interface-refused",
                    Some(&self.interface),
                    None,
                    json!({ "reason": e }),
                );
                *fault = Some(e.clone());
            }
            (Ok(addr), Some(_)) => {
                events.emit(
                    "interface-answering",
                    Some(&self.interface),
                    None,
                    json!({ "address": addr.to_string() }),
                );
                *fault = None;
            }
            _ => {}
        }
        now.ok()
    }

    /// The current fault, for messages about an ignored request.
    pub fn fault(&self) -> Option<String> {
        self.fault.lock().ok().and_then(|f| f.clone())
    }
}
