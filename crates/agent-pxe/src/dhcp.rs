//! The proxyDHCP listener of one interface and port: each request passes the interface's gate
//! (address and forwarding, read now), then `decide`, and the reply leaves by the socket it
//! came in on, which is bound to that interface.

use std::io;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pxe_dhcp::{Arrival, ClientFacts, Decision, IgnoreReason, Verdict, decide, opt, parse};
use pxe_model::PolicySnapshot;
use serde_json::{Value, json};

use crate::admission::{Drops, Identities, Revocation};
use crate::events::Events;
use crate::host::{Gate, Host};

const PROXY: u16 = 4011;

/// How often a listener looks at its stop flag while no request arrives.
const POLL: Duration = Duration::from_millis(250);
/// Larger than any DHCP message a client may send (RFC 2131 allows up to option 57's value).
const MAX_MESSAGE: usize = 4096;

/// One listening socket and what it answers with.
pub struct Listener {
    pub socket: UdpSocket,
    pub interface: String,
    /// 67 or 4011: the port `decide` judges by, whatever the socket is bound to.
    pub role: u16,
    pub gate: Arc<Gate>,
    pub host: Arc<dyn Host>,
    pub policy: Arc<PolicySnapshot>,
    pub events: Arc<dyn Events>,
    /// Bounds the refusal events.
    pub drops: Arc<Drops>,
    /// Where an answered request's UUIDs are kept for the payload paths' admission.
    pub identities: Arc<Identities>,
    /// Asked before every reply: nothing is sent once answering is revoked.
    pub revocation: Arc<Revocation>,
}

impl core::fmt::Debug for Listener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Listener")
            .field("interface", &self.interface)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// A receive error the listener waits through: the poll timeout, a peer's ICMP reset, and EINTR,
/// which a socket with a receive timeout returns after any stop of the process (SIGSTOP, a
/// cgroup freeze, a tracer attaching) even with no signal handler (signal(7)).
fn passes(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

impl Listener {
    /// Answers until `stop` is set.
    pub fn run(&self, stop: &AtomicBool) -> io::Result<()> {
        self.socket.set_read_timeout(Some(POLL))?;
        let mut buf = vec![0u8; MAX_MESSAGE];
        while !stop.load(Ordering::SeqCst) {
            match self.socket.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(source))) => {
                    self.request(buf.get(..n).unwrap_or_default(), source);
                }
                Ok(_) => {}
                Err(e) if passes(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn emit(&self, kind: &str, facts: &ClientFacts, detail: Value) {
        self.events
            .emit(kind, Some(&self.interface), facts.mac, detail);
    }

    fn request(&self, bytes: &[u8], source: SocketAddrV4) {
        // Malformed datagrams and other DHCP traffic are not a boot client's; they get nothing.
        let Ok(packet) = parse(bytes) else {
            return;
        };
        let Some(address) = self.gate.admit(self.host.as_ref(), self.events.as_ref()) else {
            if is_boot_client(&packet) {
                let facts = ClientFacts {
                    mac: packet.chaddr.first_chunk::<6>().map(|m| pxe_model::Mac(*m)),
                    ..ClientFacts::default()
                };
                let reason = self.gate.fault().unwrap_or_default();
                self.emit(
                    "dhcp-ignored",
                    &facts,
                    json!({ "port": self.role, "rule": 0, "reason": format!("interface refused: {reason}") }),
                );
            }
            return;
        };
        let arrival = Arrival {
            interface: self.interface.clone(),
            address,
            port: self.role,
            source,
        };
        let decision = decide(&packet, &arrival, &self.policy);
        // An unlisted client is dropped without its timeline; the limiter bounds the events.
        if matches!(decision.verdict, Verdict::Ignore(IgnoreReason::NotListed)) {
            self.drops.dropped(
                self.events.as_ref(),
                &self.interface,
                "dhcp",
                decision.facts.mac,
                SocketAddr::V4(source),
                "not on the answer-only list",
            );
            return;
        }
        if !decision.is_logged() {
            return;
        }
        self.emit(
            "dhcp-seen",
            &decision.facts,
            seen(&decision.facts, self.role),
        );
        match &decision.verdict {
            Verdict::Ignore(reason) => {
                let note = decision.trace.last().map(|s| s.note.clone());
                self.emit(
                    "dhcp-ignored",
                    &decision.facts,
                    json!({ "port": self.role, "rule": reason.rule(), "reason": note }),
                );
            }
            Verdict::Reply {
                packet,
                bytes,
                destination,
            } => {
                if let Err(why) = self.source_matches(source, decision.facts.mac) {
                    self.drops.refused(
                        self.events.as_ref(),
                        "dhcp-source-refused",
                        &self.interface,
                        "dhcp",
                        decision.facts.mac,
                        SocketAddr::V4(source),
                        why,
                    );
                    return;
                }
                self.reply(&decision, packet, bytes, *destination);
            }
        }
    }

    /// Whether the request's source may be answered for `chaddr` (SPEC Answer-only list). On
    /// 4011 the ACK goes to the UDP source, so the neighbour table must hold `chaddr` for it.
    /// On 67 a unicast source whose neighbour entry names another MAC is refused; a source of
    /// 0.0.0.0 has no entry, and the frame's own source MAC is the ruleset's to check.
    fn source_matches(
        &self,
        source: SocketAddrV4,
        chaddr: Option<pxe_model::Mac>,
    ) -> Result<(), &'static str> {
        let verdict = |neighbour: Option<pxe_model::Mac>| match neighbour {
            Some(mac) if Some(mac) != chaddr => {
                Err("the source address's neighbour entry names another MAC than chaddr")
            }
            None if self.role == PROXY => Err("no neighbour entry names the 4011 source's MAC"),
            _ => Ok(()),
        };
        if source.ip().is_unspecified() {
            return verdict(None);
        }
        // A refusal on the cached table is confirmed by a fresh read before it stands.
        let by = crate::host::soon();
        let cached = self.host.neighbour(*source.ip(), &self.interface, by);
        verdict(cached).or_else(|_| {
            verdict(
                self.host
                    .neighbour_confirmed(*source.ip(), &self.interface, by),
            )
        })
    }

    fn reply(
        &self,
        decision: &Decision,
        packet: &pxe_dhcp::Packet,
        bytes: &[u8],
        destination: SocketAddrV4,
    ) {
        let kind = if opt::message_type(&packet.options) == Some(opt::ACK) {
            "ack-sent"
        } else {
            "offer-sent"
        };
        let file =
            String::from_utf8_lossy(packet.options.get(opt::BOOTFILE_NAME).unwrap_or_default())
                .into_owned();
        if self.revocation.revoked() {
            return;
        }
        // Recorded before the send: a client answers the reply at once, and its TFTP or HTTP
        // request must find what this request carried. Only a reply decision reaches here, so
        // only listed MACs are recorded.
        if let Some(mac) = decision.facts.mac {
            self.identities.record(mac, &decision.facts.uuids);
        }
        match self.socket.send_to(bytes, destination) {
            Ok(_) => {
                self.emit(
                    kind,
                    &decision.facts,
                    json!({
                        "to": destination.to_string(),
                        "siaddr": packet.siaddr.to_string(),
                        "file": file,
                        "octets": bytes.len(),
                    }),
                );
            }
            Err(e) => self.emit(
                "dhcp-send-failed",
                &decision.facts,
                json!({ "to": destination.to_string(), "error": e.to_string() }),
            ),
        }
    }
}

/// Whether option 60 names a PXE or HTTP boot client, whose requests are logged.
fn is_boot_client(packet: &pxe_dhcp::Packet) -> bool {
    packet
        .options
        .get(opt::VENDOR_CLASS)
        .is_some_and(|v| v.starts_with(b"PXEClient") || v.starts_with(b"HTTPClient"))
}

/// The client's facts as `dhcp-seen` records them (SPEC `seen`).
fn seen(facts: &ClientFacts, port: u16) -> Value {
    json!({
        "port": port,
        "message_type": facts.message_type,
        "class": facts.class.map(pxe_dhcp::ClientClass::name),
        "vendor_class": facts.vendor_class,
        "arch": facts.arch.map(|a| format!("{a:#06x}")),
        "uuids": facts.uuids.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tracer attaching to the server under its unit made both DHCP listeners fail with EINTR
    /// and stop answering while the server stayed up (`cargo xtask e2e unit`).
    #[test]
    fn an_interrupted_receive_is_waited_through() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
            io::ErrorKind::ConnectionReset,
        ] {
            assert!(passes(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(!passes(&io::Error::from(io::ErrorKind::PermissionDenied)));
        assert!(!passes(&io::Error::from_raw_os_error(9)));
    }
}
