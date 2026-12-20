//! One boot-admission decision across the three protocols (SPEC Answer-only list): each
//! machine state is put to the proxyDHCP listener, then to a TFTP and an HTTP server on
//! loopback with the server's own admission, sharing the identities the DHCP answer recorded.
//! The three verdicts must agree. Every wait has a bound.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_pxe::admission::{Admit, Drops, Identities, Revocation};
use agent_pxe::dhcp::Listener;
use agent_pxe::events::Events;
use agent_pxe::host::{Gate, Host};
use pxe_dhcp::{Packet, build, opt};
use pxe_model::{
    ActiveJob, BootArch, FirstStage, JobAuthorization, Mac, Policy, PolicySnapshot, ProtectedEntry,
    ProtectedList, StageFile, Uuid,
};
use serde_json::Value;
use served_root::{NoContent, RootOptions, ServedRoot, Site};

const BOUND: Duration = Duration::from_secs(5);
const SILENCE: Duration = Duration::from_millis(600);
const MAC: Mac = Mac([0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01]);
const UUID_RAW: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
];

/// The neighbour table names `MAC` for every address.
struct Neighbours;

impl Host for Neighbours {
    fn address(&self, _: &str) -> Option<Ipv4Addr> {
        Some(Ipv4Addr::LOCALHOST)
    }
    fn forwarding(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn neighbour(&self, _: Ipv4Addr, _: &str, _: std::time::Instant) -> Option<Mac> {
        Some(MAC)
    }
}

struct Quiet(Mutex<Vec<String>>);

impl Events for Quiet {
    fn emit(&self, kind: &str, _: Option<&str>, _: Option<Mac>, _: Value) {
        self.0.lock().unwrap().push(kind.to_owned());
    }
}

impl pxe_tftp::EventSink for Quiet {
    fn emit(&self, _: pxe_tftp::TftpEvent) {}
}

impl pxe_http::EventSink for Quiet {
    fn emit(&self, _: pxe_http::HttpEvent) {}
}

fn uuid() -> Uuid {
    Uuid::wire_candidates(UUID_RAW)[0]
}

fn base() -> Policy {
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
        // Every state sets its own list; this one answers nobody.
        answer_only: BTreeSet::new(),
    }
}

fn protect(p: &mut Policy, macs: Vec<Mac>, uuids: Vec<Uuid>) {
    p.protected = ProtectedList::Readable(vec![ProtectedEntry {
        name: "nas".into(),
        macs,
        uuids,
        note: String::new(),
    }]);
}

fn approved(p: &mut Policy, uuid: Option<Uuid>) {
    p.jobs.push(ActiveJob {
        id: "job-1".into(),
        mac: MAC,
        uuid,
        chain: None,
        authorization: JobAuthorization::Approved {
            entry: "nas".into(),
        },
    });
}

/// What the client sends in option 97: nothing, the protected entry's UUID, or another.
const NONE: Option<[u8; 16]> = None;
const SAME: Option<[u8; 16]> = Some(UUID_RAW);
const OTHER: Option<[u8; 16]> = Some([0x5a; 16]);

/// The machine states, what the client sends in option 97, and whether each is answered.
/// One table, kept whole so each state reads beside its verdict.
#[allow(clippy::too_many_lines)]
fn states() -> Vec<(&'static str, Policy, Option<[u8; 16]>, bool)> {
    let listed = |macs: &[Mac]| {
        let mut p = base();
        p.answer_only = macs.iter().copied().collect();
        p
    };
    let other = Mac([0x52, 0x54, 0x00, 0xe2, 0xe0, 0x09]);
    let mut by_mac = listed(&[MAC]);
    protect(&mut by_mac, vec![MAC], Vec::new());
    let mut by_mac_job = by_mac.clone();
    approved(&mut by_mac_job, None);
    let mut both = listed(&[MAC]);
    protect(&mut both, vec![MAC], vec![uuid()]);
    let mut both_job = both.clone();
    approved(&mut both_job, Some(uuid()));
    // A job approved by MAC alone: only the entry's UUIDs can tell another UUID apart.
    let mut both_mac_job = both.clone();
    approved(&mut both_mac_job, None);
    let mut uuid_only = listed(&[MAC]);
    protect(&mut uuid_only, Vec::new(), vec![uuid()]);
    let mut unreadable = listed(&[MAC]);
    unreadable.protected = ProtectedList::Unreadable("test".into());
    let mut other_machine = listed(&[MAC]);
    protect(&mut other_machine, vec![other], vec![uuid()]);
    vec![
        ("unlisted", listed(&[other]), SAME, false),
        ("empty list", listed(&[]), SAME, false),
        ("listed, unprotected", listed(&[MAC]), SAME, true),
        (
            "listed, unprotected, no option 97",
            listed(&[MAC]),
            NONE,
            true,
        ),
        (
            "listed, protected by MAC, no job",
            by_mac.clone(),
            SAME,
            false,
        ),
        (
            "listed, protected by MAC, no job, no option 97",
            by_mac.clone(),
            NONE,
            false,
        ),
        (
            "listed, protected by MAC, no job, another UUID",
            by_mac,
            OTHER,
            false,
        ),
        (
            "listed, protected by MAC, approved job",
            by_mac_job,
            SAME,
            true,
        ),
        (
            "listed, protected by MAC and UUID, no job",
            both.clone(),
            SAME,
            false,
        ),
        (
            "listed, protected by MAC and UUID, no job, another UUID",
            both,
            OTHER,
            false,
        ),
        (
            "listed, protected by MAC and UUID, approved job",
            both_job.clone(),
            SAME,
            true,
        ),
        (
            "listed, protected by MAC and UUID, approved job, no option 97",
            both_job.clone(),
            NONE,
            true,
        ),
        (
            "listed, protected by MAC and UUID, approved job, another UUID",
            both_job,
            OTHER,
            false,
        ),
        (
            "listed, protected by MAC and UUID, job approved by MAC alone",
            both_mac_job.clone(),
            SAME,
            true,
        ),
        (
            "listed, protected by MAC and UUID, job approved by MAC alone, another UUID",
            both_mac_job,
            OTHER,
            false,
        ),
        (
            "listed, an entry named by UUID alone",
            uuid_only.clone(),
            SAME,
            false,
        ),
        (
            "listed, an entry named by UUID alone, another UUID",
            uuid_only.clone(),
            OTHER,
            false,
        ),
        (
            "listed, an entry named by UUID alone, no option 97",
            uuid_only,
            NONE,
            false,
        ),
        (
            "listed, another machine protected by MAC and UUID, no option 97",
            other_machine.clone(),
            NONE,
            true,
        ),
        (
            "listed, another machine protected by MAC and UUID, its UUID sent",
            other_machine,
            SAME,
            false,
        ),
        ("listed, protected list unreadable", unreadable, SAME, false),
    ]
}

/// An EDK2-like REQUEST to the proxy port, with option 97 holding `uuid` when given.
fn request(uuid: Option<[u8; 16]>) -> Vec<u8> {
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
    if let Some(raw) = uuid {
        let mut id = vec![0u8];
        id.extend_from_slice(&raw);
        p.options.set(opt::CLIENT_MACHINE_ID, id);
    }
    build(&p).unwrap()
}

struct Stop(Arc<AtomicBool>, Vec<std::thread::JoinHandle<()>>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        for t in self.1.drain(..) {
            let _ = t.join();
        }
    }
}

/// The three verdicts for one policy: DHCP, TFTP, HTTP.
fn verdicts(policy: Policy, uuid: Option<[u8; 16]>) -> [bool; 3] {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), b"payload").unwrap();
    let options = RootOptions {
        allow_unconfined_dev_host: true,
    };
    let site = Arc::new(
        Site::new(Arc::new(NoContent))
            .mount("", ServedRoot::with_options(dir.path(), options).unwrap())
            .unwrap(),
    );
    let policy = Arc::new(PolicySnapshot::new(policy));
    let identities = Arc::new(Identities::default());
    let events = Arc::new(Quiet(Mutex::new(Vec::new())));
    let drops = Arc::new(Drops::default());
    let host: Arc<dyn Host> = Arc::new(Neighbours);
    let admit = |protocol: &'static str| -> Arc<dyn Fn(SocketAddr, std::time::Instant) -> bool + Send + Sync> {
        let a = Admit {
            interface: "lo".into(),
            protocol,
            host: host.clone(),
            policy: policy.clone(),
            identities: identities.clone(),
            events: events.clone(),
            drops: drops.clone(),
            revocation: Arc::new(Revocation::default()),
        };
        Arc::new(move |peer, by| a.admit(peer, by))
    };
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();

    let dhcp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dhcp_addr = dhcp.local_addr().unwrap();
    let listener = Listener {
        socket: dhcp,
        interface: "lo".into(),
        role: 4011,
        gate: Arc::new(Gate::new("lo")),
        host: host.clone(),
        policy: policy.clone(),
        events: events.clone(),
        drops: drops.clone(),
        identities: identities.clone(),
        revocation: Arc::new(Revocation::default()),
    };
    let s = stop.clone();
    threads.push(std::thread::spawn(move || listener.run(&s).unwrap()));

    let tftp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tftp_addr = tftp.local_addr().unwrap();
    let server = pxe_tftp::Server::new(
        tftp,
        Arc::new(|| UdpSocket::bind("127.0.0.1:0")),
        site.clone(),
        pxe_tftp::Config::default(),
        4,
        events.clone(),
    )
    .unwrap()
    .with_admission(admit("tftp"));
    let s = stop.clone();
    threads.push(std::thread::spawn(move || server.run(&s).unwrap()));

    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = http.local_addr().unwrap();
    let server = pxe_http::Server::new(
        http,
        site,
        Arc::new(agent_pxe::content::NoReports),
        pxe_http::Config::default(),
        events.clone(),
    )
    .unwrap()
    .with_admission(admit("http"));
    let s = stop.clone();
    threads.push(std::thread::spawn(move || server.run(&s).unwrap()));
    let _stop = Stop(stop, threads);

    // DHCP first, as a client boots: its answer records the UUIDs the payload paths use.
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(&request(uuid), dhcp_addr).unwrap();
    client.set_read_timeout(Some(SILENCE)).unwrap();
    let dhcp = client.recv_from(&mut [0u8; 2048]).is_ok();

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(b"\0\x01f\0octet\0", tftp_addr).unwrap();
    client.set_read_timeout(Some(SILENCE)).unwrap();
    let mut buf = [0u8; 1024];
    let tftp = client.recv_from(&mut buf).is_ok() && buf[..2] == [0, 3];

    let mut s = TcpStream::connect_timeout(&http_addr, BOUND).unwrap();
    s.set_read_timeout(Some(BOUND)).unwrap();
    let _ = s.write_all(b"GET /f HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    let http = got.starts_with(b"HTTP/1.1 200");
    [dhcp, tftp, http]
}

#[test]
fn every_protocol_gives_each_machine_state_the_same_verdict() {
    let mut wrong = Vec::new();
    // Each row owns its listeners and policy. Overlap their receive bounds while
    // keeping the protocol sequence within each row and reporting failures in table order.
    for batch in states().chunks(8) {
        std::thread::scope(|scope| {
            let probes: Vec<_> = batch
                .iter()
                .map(|(_, policy, uuid, _)| scope.spawn(|| verdicts(policy.clone(), *uuid)))
                .collect();
            for ((name, _, _, answered), probe) in batch.iter().zip(probes) {
                let got = probe.join().unwrap();
                if got != [*answered; 3] {
                    wrong.push(format!(
                        "{name}: dhcp {} tftp {} http {}, expected {answered}",
                        got[0], got[1], got[2]
                    ));
                }
            }
        });
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
