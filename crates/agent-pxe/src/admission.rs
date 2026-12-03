//! Boot admission at the listeners (SPEC Answer-only list). Every protocol asks the one policy
//! decision, `PolicySnapshot::standing`: DHCP with the request's MAC and UUIDs, TFTP and HTTP
//! (`payload_standing`) with the MAC the kernel's neighbour table holds for the peer on the
//! arrival interface and the UUIDs its answered proxyDHCP request carried. What cannot be
//! settled is refused. Every refusal is an event, at most one per protocol and client a window,
//! carrying how many were suppressed since the last.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pxe_model::{Mac, PolicySnapshot, Refusal, Uuid};
use serde_json::json;

use crate::events::Events;
use crate::host::Host;

/// At most one `client-not-listed` event per protocol and client in this window.
pub const WINDOW: Duration = Duration::from_mins(1);
/// The most clients the limiter tracks; drops from clients beyond it share one entry.
pub const CAP: usize = 1024;

/// Who a dropped request came from: the MAC when one is known, else the peer address.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Who {
    Mac(Mac),
    Ip(IpAddr),
    /// Every client once the map is full.
    Overflow,
}

#[derive(Debug)]
struct Seen {
    emitted: Instant,
    suppressed: u64,
}

/// Bounds the drop events: one per (protocol, client) per `WINDOW`, at most `CAP` clients.
#[derive(Debug)]
pub struct Drops {
    seen: Mutex<HashMap<(&'static str, Who), Seen>>,
    window: Duration,
    cap: usize,
}

impl Default for Drops {
    fn default() -> Drops {
        Drops::new(WINDOW, CAP)
    }
}

impl Drops {
    pub fn new(window: Duration, cap: usize) -> Drops {
        Drops {
            seen: Mutex::new(HashMap::new()),
            window,
            cap,
        }
    }

    /// Counts one drop at `now`. `Some(n)` when an event is due, `n` being the drops
    /// suppressed since the last event for this client; `None` while the window holds.
    fn note(&self, protocol: &'static str, who: Who, now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().ok()?;
        let mut key = (protocol, who);
        if !seen.contains_key(&key) && seen.len() >= self.cap {
            let window = self.window;
            seen.retain(|_, s| now.saturating_duration_since(s.emitted) < window);
            if seen.len() >= self.cap {
                key.1 = Who::Overflow;
            }
        }
        match seen.get_mut(&key) {
            Some(s) if now.saturating_duration_since(s.emitted) < self.window => {
                s.suppressed = s.suppressed.saturating_add(1);
                None
            }
            Some(s) => {
                let n = s.suppressed;
                *s = Seen {
                    emitted: now,
                    suppressed: 0,
                };
                Some(n)
            }
            None => {
                seen.insert(
                    key,
                    Seen {
                        emitted: now,
                        suppressed: 0,
                    },
                );
                Some(0)
            }
        }
    }

    /// Records one silent drop and emits `kind` when the limiter allows.
    #[allow(clippy::too_many_arguments)]
    pub fn refused(
        &self,
        events: &dyn Events,
        kind: &str,
        interface: &str,
        protocol: &'static str,
        mac: Option<Mac>,
        peer: SocketAddr,
        reason: &str,
    ) {
        let who = mac.map_or(Who::Ip(peer.ip()), Who::Mac);
        if let Some(suppressed) = self.note(protocol, who, Instant::now()) {
            events.emit(
                kind,
                Some(interface),
                mac,
                json!({
                    "protocol": protocol,
                    "peer": peer.to_string(),
                    "reason": reason,
                    "suppressed": suppressed,
                }),
            );
        }
    }

    /// Records one silent drop of a client the answer-only list does not hold.
    pub fn dropped(
        &self,
        events: &dyn Events,
        interface: &str,
        protocol: &'static str,
        mac: Option<Mac>,
        peer: SocketAddr,
        reason: &str,
    ) {
        self.refused(
            events,
            "client-not-listed",
            interface,
            protocol,
            mac,
            peer,
            reason,
        );
    }
}

/// The most MACs an answer-only list may hold, which bounds the identity store: a longer
/// list is refused at load.
pub const IDENTITIES: usize = 1024;

/// The UUIDs each MAC's last answered proxyDHCP request carried, so the payload paths decide
/// protection with the identifiers the DHCP decision had. Keyed by MAC and never evicted.
/// A MAC is recorded just before its proxyDHCP reply is sent, so its next request finds the
/// record, and only listed MACs get a reply, so it holds at most one record per listed MAC,
/// at most `IDENTITIES`; every answered machine keeps its record.
#[derive(Debug, Default)]
pub struct Identities(Mutex<HashMap<Mac, Vec<Uuid>>>);

impl Identities {
    /// Records what an answered request carried, replacing that MAC's earlier record.
    pub fn record(&self, mac: Mac, uuids: &[Uuid]) {
        if let Ok(mut held) = self.0.lock() {
            held.insert(mac, uuids.to_vec());
        }
    }

    /// The UUIDs on record for `mac`, if its request was answered.
    pub fn uuids(&self, mac: Mac) -> Option<Vec<Uuid>> {
        self.0.lock().ok()?.get(&mac).cloned()
    }
}

/// Why a payload request was refused, for its event.
fn reason(refusal: &Refusal<'_>) -> (&'static str, String) {
    match refusal {
        Refusal::NotListed => (
            "client-not-listed",
            "not on the answer-only list".to_owned(),
        ),
        Refusal::Unidentified => (
            "payload-refused",
            "no neighbour entry names the peer's MAC".to_owned(),
        ),
        Refusal::Unsettled => (
            "payload-refused",
            "no proxyDHCP UUIDs on record while the protected list names UUIDs".to_owned(),
        ),
        Refusal::Unreadable => ("payload-refused", "protected list unreadable".to_owned()),
        Refusal::Protected(e) => (
            "payload-refused",
            format!("protected as {} without an authorized job", e.name),
        ),
        Refusal::Conflict(note) => ("payload-refused", format!("identity conflict: {note}")),
    }
}

/// The server's permission to answer at all. Revoked once, when its ruleset is lost or its
/// event log fails; every send path of every protocol asks it before each write, so a
/// revocation stops in-flight transfers at their next send (SPEC Answer-only list).
#[derive(Debug, Default)]
pub struct Revocation(AtomicBool);

impl Revocation {
    pub fn revoke(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn revoked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The admission TFTP and HTTP ask before reading a request and before each datagram or
/// response they send, on one interface.
pub struct Admit {
    pub interface: String,
    pub protocol: &'static str,
    pub host: Arc<dyn Host>,
    pub policy: Arc<PolicySnapshot>,
    pub identities: Arc<Identities>,
    pub events: Arc<dyn Events>,
    pub drops: Arc<Drops>,
    pub revocation: Arc<Revocation>,
}

impl core::fmt::Debug for Admit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Admit")
            .field("interface", &self.interface)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl Admit {
    /// Whether `peer` may be answered now: not once the server's permission is revoked;
    /// otherwise the full policy for the MAC the neighbour table holds for it on this
    /// interface, with the UUIDs its answered DHCP request carried. A refusal on the cached
    /// table is confirmed by a fresh read first. The lookups wait until `by` at most, and a MAC
    /// not known by then is refused.
    pub fn admit(&self, peer: SocketAddr, by: Instant) -> bool {
        if self.revocation.revoked() {
            return false;
        }
        let standing = |mac: Option<Mac>| {
            let uuids = mac.and_then(|m| self.identities.uuids(m));
            self.policy.payload_standing(mac, uuids.as_deref())
        };
        let IpAddr::V4(ip) = peer.ip() else {
            return match standing(None) {
                Ok(_) => true,
                Err(refusal) => self.refuse(peer, None, &refusal),
            };
        };
        let mac = self.host.neighbour(ip, &self.interface, by);
        if standing(mac).is_ok() {
            return true;
        }
        let mac = self.host.neighbour_confirmed(ip, &self.interface, by);
        match standing(mac) {
            Ok(_) => !self.revocation.revoked(),
            Err(refusal) => self.refuse(peer, mac, &refusal),
        }
    }

    /// Counts and reports a refusal; always false.
    fn refuse(&self, peer: SocketAddr, mac: Option<Mac>, refusal: &Refusal) -> bool {
        let (kind, why) = reason(refusal);
        self.drops.refused(
            self.events.as_ref(),
            kind,
            &self.interface,
            self.protocol,
            mac,
            peer,
            &why,
        );
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn mac(n: u8) -> Mac {
        Mac([0x52, 0x54, 0, 0xe2, 0xe0, n])
    }

    #[test]
    fn the_identity_store_keeps_every_record_a_full_list_can_make() {
        let ids = Identities::default();
        let u = |n: u8| Uuid([n; 16]);
        let at = |i: usize| {
            let [hi, lo] = u16::try_from(i).unwrap().to_be_bytes();
            Mac([0x52, 0x54, 0, 0, hi, lo])
        };
        for i in 0..IDENTITIES {
            ids.record(at(i), &[u(1)]);
        }
        for i in 0..IDENTITIES {
            assert_eq!(ids.uuids(at(i)), Some(vec![u(1)]), "record {i}");
        }
        ids.record(at(0), &[u(3)]);
        assert_eq!(
            ids.uuids(at(0)),
            Some(vec![u(3)]),
            "a later answer replaces it"
        );
    }

    #[test]
    fn one_event_per_client_a_window_with_the_suppressed_count() {
        let d = Drops::new(Duration::from_secs(60), 8);
        let t = Instant::now();
        assert_eq!(d.note("tftp", Who::Mac(mac(2)), t), Some(0));
        for i in 1..=5 {
            assert_eq!(
                d.note("tftp", Who::Mac(mac(2)), t + Duration::from_secs(i)),
                None
            );
        }
        assert_eq!(
            d.note("http", Who::Mac(mac(2)), t),
            Some(0),
            "each protocol has its own window"
        );
        assert_eq!(
            d.note("tftp", Who::Mac(mac(3)), t),
            Some(0),
            "and each client"
        );
        assert_eq!(
            d.note("tftp", Who::Mac(mac(2)), t + Duration::from_secs(60)),
            Some(5)
        );
        assert_eq!(
            d.note("tftp", Who::Mac(mac(2)), t + Duration::from_secs(61)),
            None
        );
    }

    #[test]
    fn clients_beyond_the_cap_share_one_entry() {
        let d = Drops::new(Duration::from_secs(60), 2);
        let t = Instant::now();
        assert_eq!(d.note("dhcp", Who::Mac(mac(1)), t), Some(0));
        assert_eq!(d.note("dhcp", Who::Mac(mac(2)), t), Some(0));
        assert_eq!(
            d.note("dhcp", Who::Mac(mac(3)), t),
            Some(0),
            "the overflow entry"
        );
        assert_eq!(
            d.note("dhcp", Who::Mac(mac(4)), t),
            None,
            "shares its window"
        );
        assert!(d.seen.lock().unwrap().len() <= 3, "the map stays bounded");
        let later = t + Duration::from_secs(60);
        assert_eq!(
            d.note("dhcp", Who::Mac(mac(5)), later),
            Some(0),
            "expired entries make room"
        );
    }
}
