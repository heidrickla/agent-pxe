//! The proxyDHCP listener on loopback with a fixed host: the interface gate, the decision and the
//! reply's socket. Every wait has a bound.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_pxe::admission::{Admit, Drops, Identities, Revocation};
use agent_pxe::dhcp::Listener;
use agent_pxe::events::Events;
use agent_pxe::host::{Gate, Host, soon};
use pxe_dhcp::{Packet, build, opt, parse};
use pxe_model::{BootArch, FirstStage, Mac, Policy, PolicySnapshot, ProtectedList, StageFile};
use serde_json::Value;

const BOUND: Duration = Duration::from_secs(5);
/// How long a test waits to conclude that no reply comes.
const SILENCE: Duration = Duration::from_millis(600);
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const MAC: Mac = Mac([0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01]);

/// A host whose forwarding check the test switches.
struct FixedHost {
    forwarding_on: AtomicBool,
    /// The MAC every neighbour lookup finds.
    known: Option<Mac>,
}

impl Host for FixedHost {
    fn address(&self, _interface: &str) -> Option<Ipv4Addr> {
        Some(SERVER)
    }
    fn forwarding(&self, _interface: &str) -> Result<(), String> {
        if self.forwarding_on.load(Ordering::SeqCst) {
            Err("ip_forward is 1".into())
        } else {
            Ok(())
        }
    }
    fn neighbour(&self, _ip: Ipv4Addr, _interface: &str, _by: std::time::Instant) -> Option<Mac> {
        self.known
    }
}

struct Recorder(Mutex<Sender<(String, Value)>>);

impl Events for Recorder {
    fn emit(&self, kind: &str, _interface: Option<&str>, _mac: Option<Mac>, detail: Value) {
        let _ = self.0.lock().unwrap().send((kind.to_owned(), detail));
    }
}

fn policy() -> Policy {
    Policy {
        hold: false,
        protected: ProtectedList::Readable(Vec::new()),
        clients: BTreeMap::new(),
        jobs: Vec::new(),
        defaults: BTreeMap::from([(BootArch::X64Uefi, FirstStage::Ours)]),
        stage_files: vec![StageFile {
            stage: FirstStage::Ours,
            arch: BootArch::X64Uefi,
            path: "fs/x64-uefi/pxe-loader.efi".into(),
        }],
        http_port: 80,
        // The test client is listed; tests about the list set their own.
        answer_only: [MAC].into_iter().collect(),
    }
}

/// An EDK2-like REQUEST to the proxy port.
fn request() -> Vec<u8> {
    let mut p = Packet::empty();
    p.op = 1;
    p.htype = 1;
    p.hlen = 6;
    p.xid = 0x1234_5678;
    p.ciaddr = Ipv4Addr::LOCALHOST;
    p.chaddr[..6].copy_from_slice(&MAC.0);
    p.options.set(opt::MESSAGE_TYPE, [opt::REQUEST]);
    p.options
        .set(opt::VENDOR_CLASS, "PXEClient:Arch:00007:UNDI:003000");
    p.options.set(opt::CLIENT_ARCH, [0, 7]);
    build(&p).unwrap()
}

struct Running {
    client: UdpSocket,
    server: std::net::SocketAddr,
    host: Arc<FixedHost>,
    revocation: Arc<Revocation>,
    identities: Arc<Identities>,
    events: Receiver<(String, Value)>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn start() -> Running {
    start_with(policy())
}

fn start_with(policy: Policy) -> Running {
    start_as(policy, 4011, Some(MAC))
}

/// A listener in `role` whose host's neighbour table names `known` for every address.
fn start_as(policy: Policy, role: u16, known: Option<Mac>) -> Running {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = socket.local_addr().unwrap();
    let host = Arc::new(FixedHost {
        forwarding_on: AtomicBool::new(false),
        known,
    });
    let (tx, rx) = channel();
    let revocation = Arc::new(Revocation::default());
    let identities = Arc::new(Identities::default());
    let listener = Listener {
        socket,
        interface: "lo".into(),
        role,
        gate: Arc::new(Gate::new("lo")),
        host: host.clone(),
        policy: Arc::new(PolicySnapshot::new(policy)),
        events: Arc::new(Recorder(Mutex::new(tx))),
        drops: Arc::new(Drops::default()),
        identities: identities.clone(),
        revocation: revocation.clone(),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let thread = std::thread::spawn(move || listener.run(&s).unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    Running {
        client,
        server,
        host,
        revocation,
        identities,
        events: rx,
        stop,
        thread: Some(thread),
    }
}

impl Running {
    fn ask(&self, wait: Duration) -> Option<Packet> {
        self.client.send_to(&request(), self.server).unwrap();
        self.client.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0u8; 2048];
        match self.client.recv_from(&mut buf) {
            Ok((n, from)) => {
                assert_eq!(
                    from, self.server,
                    "the reply leaves by the listening socket"
                );
                Some(parse(&buf[..n]).unwrap())
            }
            Err(_) => None,
        }
    }

    /// Events until `kind` arrives, within the bound.
    fn until(&self, kind: &str) -> Vec<(String, Value)> {
        let mut seen = Vec::new();
        loop {
            let e = self
                .events
                .recv_timeout(BOUND)
                .unwrap_or_else(|_| panic!("no {kind} event; saw {seen:?}"));
            let done = e.0 == kind;
            seen.push(e);
            if done {
                return seen;
            }
        }
    }
}

#[test]
fn request_is_acknowledged_with_the_interface_address() {
    let r = start();
    let ack = r.ask(BOUND).expect("an ACK");
    assert_eq!(opt::message_type(&ack.options), Some(opt::ACK));
    assert_eq!(ack.siaddr, SERVER);
    assert_eq!(ack.options.get(opt::SERVER_ID), Some(&SERVER.octets()[..]));
    assert_eq!(ack.file_name(), b"fs/x64-uefi/pxe-loader.efi");
    let events = r.until("ack-sent");
    assert_eq!(events[0].0, "dhcp-seen");
}

#[test]
fn forwarding_on_refuses_the_interface_and_recovers() {
    let r = start();
    r.host.forwarding_on.store(true, Ordering::SeqCst);
    assert!(r.ask(SILENCE).is_none(), "no answer while forwarding is on");
    let events = r.until("dhcp-ignored");
    assert_eq!(events[0].0, "interface-refused");
    assert_eq!(events[1].1["rule"], 0);
    // A second request while refused is ignored without a second refusal event.
    assert!(r.ask(SILENCE).is_none());
    assert_eq!(r.until("dhcp-ignored").len(), 1);

    r.host.forwarding_on.store(false, Ordering::SeqCst);
    assert!(
        r.ask(BOUND).is_some(),
        "answers resume once forwarding is off"
    );
    let events = r.until("ack-sent");
    assert_eq!(events[0].0, "interface-answering");
}

#[test]
fn unreadable_protected_list_silences() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = socket.local_addr().unwrap();
    let (tx, rx) = channel();
    let mut p = policy();
    p.protected = ProtectedList::Unreadable("test".into());
    let p = PolicySnapshot::new(p);
    let listener = Listener {
        socket,
        interface: "lo".into(),
        role: 4011,
        gate: Arc::new(Gate::new("lo")),
        host: Arc::new(FixedHost {
            forwarding_on: AtomicBool::new(false),
            known: Some(MAC),
        }),
        policy: Arc::new(p),
        events: Arc::new(Recorder(Mutex::new(tx))),
        drops: Arc::new(Drops::default()),
        identities: Arc::new(Identities::default()),
        revocation: Arc::new(Revocation::default()),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let thread = std::thread::spawn(move || listener.run(&s).unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(&request(), server).unwrap();
    client.set_read_timeout(Some(SILENCE)).unwrap();
    assert!(client.recv_from(&mut [0u8; 1024]).is_err());
    let mut kinds = Vec::new();
    while let Ok((k, d)) = rx.recv_timeout(BOUND) {
        kinds.push(k.clone());
        if k == "dhcp-ignored" {
            assert_eq!(d["rule"], 7);
            break;
        }
    }
    assert_eq!(kinds, ["dhcp-seen", "dhcp-ignored"]);
    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();
}

#[test]
fn reply_destination_is_the_source() {
    let r = start();
    let ack = r.ask(BOUND).unwrap();
    assert_eq!(ack.xid, 0x1234_5678);
    let addr = match r.client.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        std::net::SocketAddr::V6(_) => unreachable!(),
    };
    let events = r.until("ack-sent");
    assert_eq!(
        events.last().unwrap().1["to"],
        SocketAddrV4::new(*addr.ip(), addr.port()).to_string()
    );
}

const OTHER: Mac = Mac([0x52, 0x54, 0x00, 0xe2, 0xe0, 0x02]);

fn listing(macs: &[Mac]) -> Policy {
    let mut p = policy();
    p.answer_only = macs.iter().copied().collect();
    p
}

#[test]
fn an_unlisted_client_gets_nothing_and_one_bounded_event() {
    let r = start_with(listing(&[OTHER]));
    assert!(r.ask(SILENCE).is_none(), "no answer to an unlisted MAC");
    let events = r.until("client-not-listed");
    assert_eq!(
        events.len(),
        1,
        "no timeline for an unlisted client: {events:?}"
    );
    assert_eq!(events[0].1["protocol"], "dhcp");
    assert_eq!(events[0].1["suppressed"], 0);
    assert!(r.ask(SILENCE).is_none());
    assert!(
        r.events.recv_timeout(SILENCE).is_err(),
        "a second drop inside the window is counted, not logged"
    );
}

#[test]
fn a_listed_client_is_answered_and_an_empty_list_answers_nobody() {
    let r = start_with(listing(&[MAC, OTHER]));
    assert!(r.ask(BOUND).is_some());
    let r = start_with(listing(&[]));
    assert!(r.ask(SILENCE).is_none());
    assert_eq!(r.until("client-not-listed").len(), 1);
}

fn admit(known: Option<Mac>, list: &[Mac]) -> (Admit, Receiver<(String, Value)>) {
    let mut p = policy();
    p.answer_only = list.iter().copied().collect();
    let (tx, rx) = channel();
    let admit = Admit {
        interface: "lo".into(),
        protocol: "tftp",
        host: Arc::new(FixedHost {
            forwarding_on: AtomicBool::new(false),
            known,
        }),
        policy: Arc::new(PolicySnapshot::new(p)),
        identities: Arc::new(Identities::default()),
        events: Arc::new(Recorder(Mutex::new(tx))),
        drops: Arc::new(Drops::default()),
        revocation: Arc::new(Revocation::default()),
    };
    (admit, rx)
}

#[test]
fn tftp_and_http_admit_by_the_neighbour_tables_mac() {
    let peer: std::net::SocketAddr = "192.0.2.100:1234".parse().unwrap();
    let (a, rx) = admit(Some(MAC), &[MAC, OTHER]);
    assert!(a.admit(peer, soon()));
    let (a, rx2) = admit(Some(MAC), &[MAC]);
    assert!(a.admit(peer, soon()));
    let (a, rx3) = admit(Some(OTHER), &[MAC]);
    assert!(!a.admit(peer, soon()), "an unlisted neighbour is refused");
    let (kind, detail) = rx3.recv_timeout(BOUND).unwrap();
    assert_eq!(kind, "client-not-listed");
    assert_eq!(detail["protocol"], "tftp");
    assert_eq!(detail["peer"], "192.0.2.100:1234");
    for list in [&[MAC][..], &[]] {
        let (a, rx4) = admit(None, list);
        assert!(
            !a.admit(peer, soon()),
            "a peer without a neighbour entry is refused"
        );
        let (kind, detail) = rx4.recv_timeout(BOUND).unwrap();
        assert_eq!(kind, "payload-refused");
        assert_eq!(detail["reason"], "no neighbour entry names the peer's MAC");
    }
    let (a, _rx5) = admit(Some(MAC), &[]);
    assert!(!a.admit(peer, soon()), "an empty list admits nobody");
    for rx in [rx, rx2] {
        assert!(rx.try_recv().is_err(), "an admitted peer makes no event");
    }
}

#[test]
fn a_4011_source_without_a_neighbour_entry_for_chaddr_gets_nothing() {
    for known in [None, Some(OTHER)] {
        let r = start_as(policy(), 4011, known);
        assert!(r.ask(SILENCE).is_none(), "no ACK to an unproven source");
        let events = r.until("dhcp-source-refused");
        assert_eq!(events.last().unwrap().1["protocol"], "dhcp");
        assert!(
            events.iter().all(|e| e.0 != "ack-sent"),
            "nothing sent: {events:?}"
        );
    }
}

/// What a DISCOVER to 67 from the test's unicast source came to: the first of an offer, a
/// failed send of it (loopback has no broadcast route) or a refusal.
fn discover_outcome(r: &Running) -> String {
    let mut p = parse(&request()).unwrap();
    p.ciaddr = Ipv4Addr::UNSPECIFIED;
    p.options.set(opt::MESSAGE_TYPE, [opt::DISCOVER]);
    r.client.send_to(&build(&p).unwrap(), r.server).unwrap();
    loop {
        let (kind, _) = r.events.recv_timeout(BOUND).expect("an outcome event");
        if matches!(
            kind.as_str(),
            "offer-sent" | "dhcp-send-failed" | "dhcp-source-refused"
        ) {
            return kind;
        }
    }
}

#[test]
fn a_67_unicast_source_whose_neighbour_names_another_mac_gets_nothing() {
    let r = start_as(policy(), 67, Some(OTHER));
    assert_eq!(discover_outcome(&r), "dhcp-source-refused");
    // No neighbour entry on 67 settles nothing either way; the ruleset holds the frame's MAC.
    for known in [None, Some(MAC)] {
        let r = start_as(policy(), 67, known);
        assert_ne!(discover_outcome(&r), "dhcp-source-refused");
    }
}

#[test]
fn the_identity_is_recorded_before_the_reply_is_sent() {
    // On loopback the offer's broadcast cannot be sent; the record is made before the send,
    // so a client's TFTP request right after the reply always finds it.
    let r = start_as(policy(), 67, Some(MAC));
    let outcome = discover_outcome(&r);
    assert!(
        outcome == "dhcp-send-failed" || outcome == "offer-sent",
        "{outcome}"
    );
    assert!(r.identities.uuids(MAC).is_some(), "{outcome}");
}

#[test]
fn a_revoked_server_admits_nobody_and_replies_to_nobody() {
    let peer: std::net::SocketAddr = "192.0.2.100:1234".parse().unwrap();
    let (a, _rx) = admit(Some(MAC), &[MAC]);
    assert!(a.admit(peer, soon()));
    a.revocation.revoke();
    assert!(!a.admit(peer, soon()), "revoked, nobody is admitted");
    let r = start();
    assert!(r.ask(BOUND).is_some());
    r.revocation.revoke();
    assert!(r.ask(SILENCE).is_none(), "revoked, no DHCP reply is sent");
}
