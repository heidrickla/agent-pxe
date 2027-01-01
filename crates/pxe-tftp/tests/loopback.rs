//! The UDP server against an in-test client on 127.0.0.1 and unprivileged ports. Retransmit
//! bounds are configured in milliseconds; every receive has a bound.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use pxe_tftp::codec::{encode, parse};
use pxe_tftp::{
    Admission, Config, EventSink, Packet, Request, Server, Spawner, TftpEvent, spawn_thread,
};
use served_root::{NoContent, RootOptions, ServedRoot, Site};

/// The longest any receive in these tests waits for a packet that should come.
const BOUND: Duration = Duration::from_secs(5);

/// A root on this host, allowed on a development host: these tests run on Windows too.
fn dev_root(path: impl AsRef<std::path::Path>) -> std::io::Result<ServedRoot> {
    ServedRoot::with_options(
        path,
        RootOptions {
            allow_unconfined_dev_host: true,
        },
    )
}

struct Events(Mutex<Sender<TftpEvent>>);

impl EventSink for Events {
    fn emit(&self, event: TftpEvent) {
        let _ = self.0.lock().unwrap().send(event);
    }
}

struct Harness {
    addr: SocketAddr,
    events: Receiver<TftpEvent>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: tempfile::TempDir,
}

impl Harness {
    fn root(&self) -> PathBuf {
        self.dir.path().join("srv")
    }

    /// The next event, waiting at most `BOUND`.
    fn event(&self) -> TftpEvent {
        self.events
            .recv_timeout(BOUND)
            .expect("an event within the bound")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn start(config: Config) -> Harness {
    start_capped(config, 8)
}

fn start_capped(config: Config, max_transfers: usize) -> Harness {
    start_spawning(config, max_transfers, None, None)
}

fn start_spawning(
    config: Config,
    max_transfers: usize,
    spawn: Option<Arc<Spawner>>,
    admit: Option<Arc<Admission>>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("srv");
    fs::create_dir_all(root.join("boot")).unwrap();
    fs::write(root.join("boot/bcd"), b"BCD hive").unwrap();
    fs::write(dir.path().join("x"), b"SECRET").unwrap();
    fs::write(root.join("etc-passwd-inside"), b"inside").unwrap();
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/passwd"), b"inside").unwrap();
    let site = Site::new(Arc::new(NoContent))
        .mount("", dev_root(&root).unwrap())
        .unwrap();
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = channel();
    let server = Server::new(
        listener,
        Arc::new(|| UdpSocket::bind("127.0.0.1:0")),
        Arc::new(site),
        config,
        max_transfers,
        Arc::new(Events(Mutex::new(tx))),
    )
    .unwrap();
    let server = match spawn {
        Some(spawn) => server.with_spawner(spawn),
        None => server,
    };
    let server = match admit {
        Some(admit) => server.with_admission(admit),
        None => server,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = std::thread::spawn(move || server.run(&flag).unwrap());
    Harness {
        addr,
        events: rx,
        stop,
        thread: Some(thread),
        dir,
    }
}

fn config() -> Config {
    Config {
        max_blksize: 1468,
        max_windowsize: 16,
        retransmit: Duration::from_millis(1000),
        retries: 5,
        ..Config::default()
    }
}

struct Client {
    sock: UdpSocket,
}

impl Client {
    fn new() -> Client {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(BOUND)).unwrap();
        Client { sock }
    }

    fn send(&self, to: SocketAddr, p: &Packet) {
        self.sock.send_to(&encode(p), to).unwrap();
    }

    fn rrq(&self, to: SocketAddr, name: &[u8], options: &[(&str, &str)]) {
        self.send(
            to,
            &Packet::Rrq(Request {
                filename: name.to_vec(),
                mode: "octet".into(),
                options: options
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            }),
        );
    }

    fn recv(&self) -> (Packet, SocketAddr) {
        let mut buf = vec![0u8; 70_000];
        let (n, from) = self
            .sock
            .recv_from(&mut buf)
            .expect("a packet within the bound");
        (parse(&buf[..n]).unwrap(), from)
    }

    /// Whether anything arrives within `wait`, for checks that something is not sent.
    fn quiet_for(&self, wait: Duration) -> bool {
        self.sock.set_read_timeout(Some(wait)).unwrap();
        let mut buf = vec![0u8; 70_000];
        let quiet = self.sock.recv_from(&mut buf).is_err();
        self.sock.set_read_timeout(Some(BOUND)).unwrap();
        quiet
    }

    /// A whole transfer: OACK handling, windows, ACK of the last block of each window.
    fn get(
        &self,
        server: SocketAddr,
        name: &[u8],
        options: &[(&str, &str)],
    ) -> (Vec<u8>, Vec<(String, String)>) {
        self.rrq(server, name, options);
        let mut blksize = 512usize;
        let mut window = 1usize;
        let mut oack = Vec::new();
        let mut out = Vec::new();
        let mut expect: u16 = 1;
        let (first, tid) = self.recv();
        let mut pending = Some(first);
        loop {
            let mut in_window = 0usize;
            let mut last = None;
            loop {
                let p = pending.take().unwrap_or_else(|| {
                    let (p, from) = self.recv();
                    assert_eq!(from, tid);
                    p
                });
                match p {
                    Packet::Oack(o) => {
                        for (k, v) in &o {
                            match k.as_str() {
                                "blksize" => blksize = v.parse().unwrap(),
                                "windowsize" => window = v.parse().unwrap(),
                                _ => {}
                            }
                        }
                        oack = o;
                        self.send(tid, &Packet::Ack(0));
                        break;
                    }
                    Packet::Data { block, data } => {
                        assert_eq!(block, expect, "blocks in order");
                        expect = expect.wrapping_add(1);
                        let done = data.len() < blksize;
                        out.extend_from_slice(&data);
                        in_window += 1;
                        last = Some(block);
                        if done {
                            self.send(tid, &Packet::Ack(block));
                            return (out, oack);
                        }
                        if in_window == window {
                            break;
                        }
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            if let Some(b) = last {
                self.send(tid, &Packet::Ack(b));
            }
        }
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn write_file(h: &Harness, name: &str, len: usize) -> Vec<u8> {
    let data = pattern(len);
    fs::write(h.root().join(name), &data).unwrap();
    data
}

#[test]
fn plain_rrq() {
    let h = start(config());
    let data = write_file(&h, "plain.bin", 5000);
    let (got, oack) = Client::new().get(h.addr, b"plain.bin", &[]);
    assert_eq!(got, data);
    assert!(oack.is_empty());
    assert!(matches!(
        h.event(),
        TftpEvent::Started {
            size: 5000,
            blksize: 512,
            ..
        }
    ));
    assert!(matches!(h.event(), TftpEvent::Done { bytes: 5000, .. }));
}

#[test]
fn oack_then_ack_0_with_blksize_capped_and_tsize_answered() {
    let h = start(config());
    let data = write_file(&h, "big.bin", 100_000);
    let (got, oack) =
        Client::new().get(h.addr, b"big.bin", &[("blksize", "65464"), ("tsize", "0")]);
    assert_eq!(got, data);
    assert_eq!(
        oack,
        vec![
            ("blksize".to_owned(), "1468".to_owned()),
            ("tsize".to_owned(), "100000".to_owned())
        ]
    );
}

#[test]
fn windowsize_4_delivery() {
    let h = start(config());
    let data = write_file(&h, "w.bin", 512 * 21 + 7);
    let (got, oack) = Client::new().get(h.addr, b"w.bin", &[("windowsize", "4")]);
    assert_eq!(got, data);
    assert_eq!(oack, vec![("windowsize".to_owned(), "4".to_owned())]);
}

#[test]
fn rollover_past_65535_blocks_at_blksize_8() {
    let h = start(config());
    let data = write_file(&h, "roll.bin", 8 * 65_600 + 5);
    let (got, _) = Client::new().get(
        h.addr,
        b"roll.bin",
        &[("blksize", "8"), ("windowsize", "16")],
    );
    assert_eq!(got.len(), data.len());
    assert_eq!(got, data);
}

#[test]
fn dropped_ack_causes_one_retransmit_of_that_window() {
    let mut cfg = config();
    cfg.retransmit = Duration::from_millis(100);
    let h = start(cfg);
    let data = write_file(&h, "r.bin", 512 * 2 + 1);
    let c = Client::new();
    c.rrq(h.addr, b"r.bin", &[("windowsize", "2")]);
    let (oack, tid) = c.recv();
    assert!(matches!(oack, Packet::Oack(_)));
    c.send(tid, &Packet::Ack(0));
    let first: Vec<Packet> = (0..2).map(|_| c.recv().0).collect();
    // No ACK: the same window comes again once, after the retransmit interval.
    let again: Vec<Packet> = (0..2).map(|_| c.recv().0).collect();
    assert_eq!(first, again);
    c.send(tid, &Packet::Ack(2));
    let (last, _) = c.recv();
    assert_eq!(
        last,
        Packet::Data {
            block: 3,
            data: data[1024..].to_vec()
        }
    );
    c.send(tid, &Packet::Ack(3));
    assert!(matches!(h.event(), TftpEvent::Started { .. }));
    assert!(matches!(h.event(), TftpEvent::Done { bytes: 1025, .. }));
}

#[test]
fn no_ack_after_retries_ends_with_error_0_and_an_event() {
    let mut cfg = config();
    cfg.retransmit = Duration::from_millis(50);
    cfg.retries = 2;
    // Test retry exhaustion, not the whole-transfer time bound. A 100-byte
    // fixture at the default 16 KiB/s leaves only 6 ms beyond the 150 ms
    // retry budget for real scheduling and reads. One short final block at
    // the minimum allowed rate leaves nearly 500 ms of separate allowance.
    cfg.min_rate = 1024;
    let h = start(cfg);
    let data = write_file(&h, "t.bin", 511);
    let c = Client::new();
    c.rrq(h.addr, b"t.bin", &[]);
    let (first, tid) = c.recv();
    assert_eq!(first, Packet::Data { block: 1, data });
    for _ in 0..cfg.retries {
        assert_eq!(c.recv(), (first.clone(), tid), "same unacknowledged block");
    }
    let message = "timed out waiting for an acknowledgement";
    assert_eq!(
        c.recv(),
        (
            Packet::Error {
                code: 0,
                message: message.into()
            },
            tid
        )
    );
    assert!(matches!(h.event(), TftpEvent::Started { .. }));
    assert!(
        matches!(h.event(), TftpEvent::Error { code: 0, message: actual, .. } if actual == message)
    );
}

#[test]
fn duplicate_ack_causes_no_resend() {
    let h = start(config());
    write_file(&h, "d.bin", 1500);
    let c = Client::new();
    c.rrq(h.addr, b"d.bin", &[]);
    let (_, tid) = c.recv();
    c.send(tid, &Packet::Ack(1));
    assert!(matches!(c.recv().0, Packet::Data { block: 2, .. }));
    c.send(tid, &Packet::Ack(1));
    assert!(
        c.quiet_for(Duration::from_millis(300)),
        "block 2 is not sent twice"
    );
}

#[test]
fn foreign_port_gets_error_5_and_the_transfer_completes() {
    let h = start(config());
    let data = write_file(&h, "f.bin", 700);
    let c = Client::new();
    c.rrq(h.addr, b"f.bin", &[]);
    let (first, tid) = c.recv();
    let stranger = Client::new();
    stranger.send(tid, &Packet::Ack(1));
    assert!(matches!(stranger.recv().0, Packet::Error { code: 5, .. }));
    c.send(tid, &Packet::Ack(1));
    let (second, _) = c.recv();
    c.send(tid, &Packet::Ack(2));
    let mut got = Vec::new();
    for p in [first, second] {
        let Packet::Data { data, .. } = p else {
            panic!()
        };
        got.extend_from_slice(&data);
    }
    assert_eq!(got, data);
    assert!(matches!(h.event(), TftpEvent::Started { .. }));
    assert!(matches!(h.event(), TftpEvent::Done { .. }));
}

#[test]
fn wrq_gets_error_2() {
    let h = start(config());
    let c = Client::new();
    c.send(
        h.addr,
        &Packet::Wrq(Request {
            filename: b"new".to_vec(),
            mode: "octet".into(),
            options: vec![],
        }),
    );
    assert!(matches!(c.recv().0, Packet::Error { code: 2, .. }));
    assert!(!h.root().join("new").exists());
}

#[test]
fn non_octet_mode_gets_error_0() {
    let h = start(config());
    write_file(&h, "m.bin", 10);
    let c = Client::new();
    c.send(
        h.addr,
        &Packet::Rrq(Request {
            filename: b"m.bin".to_vec(),
            mode: "netascii".into(),
            options: vec![],
        }),
    );
    let (p, _) = c.recv();
    let Packet::Error { code: 0, message } = p else {
        panic!("{p:?}")
    };
    assert!(message.contains("octet"));
}

#[test]
fn malformed_request_gets_error_4() {
    let h = start(config());
    let c = Client::new();
    c.sock.send_to(b"\x00\x01no-nul", h.addr).unwrap();
    assert!(matches!(c.recv().0, Packet::Error { code: 4, .. }));
}

#[test]
fn client_error_8_after_oack_ends_the_transfer_with_no_reply() {
    let h = start(config());
    write_file(&h, "p.bin", 10_000);
    let c = Client::new();
    c.rrq(h.addr, b"p.bin", &[("tsize", "0")]);
    let (oack, tid) = c.recv();
    assert_eq!(oack, Packet::Oack(vec![("tsize".into(), "10000".into())]));
    c.send(
        tid,
        &Packet::Error {
            code: 8,
            message: "probe".into(),
        },
    );
    assert!(matches!(h.event(), TftpEvent::Started { .. }));
    assert!(matches!(h.event(), TftpEvent::ClientAbort { code: 8, .. }));
    assert!(c.quiet_for(Duration::from_millis(300)));
}

#[test]
fn traversal_attempts_get_error_2_or_1_and_never_the_outside_file() {
    let h = start(config());
    for (name, code) in [
        (&b"../x"[..], 2u16),
        (b"..\\x", 2),
        (b"a/../../x", 2),
        (b"C:x", 2),
        // A NUL ends a TFTP string, so a name holding one makes the request malformed.
        (b"x\0y", 4),
        (b"x", 1),
        (b"missing", 1),
        (b"boot", 1),
    ] {
        let c = Client::new();
        c.rrq(h.addr, name, &[]);
        let (p, _) = c.recv();
        let Packet::Error { code: got, .. } = p else {
            panic!("{name:?}: {p:?}")
        };
        assert_eq!(got, code, "{name:?}");
        assert!(matches!(h.event(), TftpEvent::Error { .. }));
    }
    let (inside, _) = Client::new().get(h.addr, b"/etc/passwd", &[]);
    assert_eq!(inside, b"inside", "/etc/passwd resolves inside the root");
}

#[cfg(unix)]
#[test]
fn symlink_out_of_the_root_is_refused() {
    let h = start(config());
    std::os::unix::fs::symlink(h.dir.path().join("x"), h.root().join("link")).unwrap();
    let c = Client::new();
    c.rrq(h.addr, b"link", &[]);
    assert!(matches!(c.recv().0, Packet::Error { code: 2, .. }));
}

#[test]
fn windows_boot_manager_path_finds_the_lowercase_file() {
    let h = start(config());
    let (got, _) = Client::new().get(h.addr, b"\\Boot\\BCD", &[]);
    assert_eq!(got, b"BCD hive");
}

#[test]
fn a_request_over_the_transfer_cap_gets_error_0_busy() {
    let h = start_capped(config(), 1);
    write_file(&h, "c.bin", 5000);
    let first = Client::new();
    first.rrq(h.addr, b"c.bin", &[]);
    assert!(matches!(first.recv().0, Packet::Data { block: 1, .. }));
    assert!(matches!(h.event(), TftpEvent::Started { .. }));
    let second = Client::new();
    second.rrq(h.addr, b"c.bin", &[]);
    let (p, from) = second.recv();
    assert_eq!(from, h.addr, "busy comes from the listening port");
    assert!(matches!(p, Packet::Error { code: 0, ref message } if message == "server busy"));
    let busy = h.event();
    assert!(matches!(busy, TftpEvent::Busy { .. }));
    assert_eq!(busy.kind(), "tftp-busy");
}

#[test]
fn stop_ends_the_listener_without_a_wake_request() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let site = Site::new(Arc::new(NoContent))
        .mount("", dev_root(dir.path()).unwrap())
        .unwrap();
    let server = Server::new(
        listener,
        Arc::new(|| UdpSocket::bind("127.0.0.1:0")),
        Arc::new(site),
        config(),
        1,
        Arc::new(Events(Mutex::new(channel().0))),
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (done_tx, done) = channel();
    let flag = stop.clone();
    std::thread::spawn(move || {
        let _ = done_tx.send(server.run(&flag).is_ok());
    });
    // One request first, so the loop is past its first look at the flag and waiting.
    let c = Client::new();
    c.sock.send_to(b"\x00\x01no-nul", addr).unwrap();
    assert!(matches!(c.recv().0, Packet::Error { code: 4, .. }));
    stop.store(true, Ordering::SeqCst);
    assert_eq!(
        done.recv_timeout(BOUND),
        Ok(true),
        "run returned after stop"
    );
}

#[test]
fn a_server_with_a_bad_config_is_never_built() {
    let site = || Arc::new(Site::new(Arc::new(NoContent)));
    let build = |config: Config, cap: usize| {
        Server::new(
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(|| UdpSocket::bind("127.0.0.1:0")),
            site(),
            config,
            cap,
            Arc::new(Events(Mutex::new(channel().0))),
        )
    };
    assert!(build(config(), 1).is_ok());
    assert!(build(config(), 0).is_err());
    let slow = Config {
        min_rate: 0,
        ..config()
    };
    assert!(build(slow, 1).is_err());
}

/// A spawner that refuses its first thread as an exhausted system would, then makes real
/// ones.
fn refusing_once() -> Arc<Spawner> {
    let refused = AtomicBool::new(false);
    Arc::new(move |work: Box<dyn FnOnce() + Send>| {
        if refused.swap(true, Ordering::SeqCst) {
            spawn_thread(work)
        } else {
            drop(work);
            Err(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "no thread can be made",
            ))
        }
    })
}

#[test]
fn a_request_whose_thread_cannot_be_made_gets_an_error_and_frees_its_slot() {
    let h = start_spawning(config(), 1, Some(refusing_once()), None);
    let data = write_file(&h, "f", 3000);
    let c = Client::new();
    c.rrq(h.addr, b"f", &[]);
    let (refused, from) = c.recv();
    assert!(
        matches!(refused, Packet::Error { code: 0, .. }),
        "{refused:?}"
    );
    assert_eq!(from, h.addr, "the refusal comes from the listener");
    assert!(matches!(h.event(), TftpEvent::SpawnFailed { .. }));
    // At a cap of one, a slot still held would get this request a busy error; a dead
    // listener would get it nothing.
    let (got, _) = c.get(h.addr, b"f", &[]);
    assert_eq!(got, data);
}

#[test]
fn a_peer_the_admission_refuses_gets_nothing_and_an_admitted_one_is_served() {
    let refused = Client::new();
    let refused_port = refused.sock.local_addr().unwrap().port();
    let admit: Arc<Admission> = Arc::new(move |peer: SocketAddr, _| peer.port() != refused_port);
    let h = start_spawning(config(), 8, None, Some(admit));
    refused.rrq(h.addr, b"boot/bcd", &[]);
    assert!(
        refused.quiet_for(Duration::from_millis(500)),
        "a refused peer gets no packet"
    );
    assert!(
        h.events.recv_timeout(Duration::from_millis(200)).is_err(),
        "a refused request starts nothing"
    );
    let (got, _) = Client::new().get(h.addr, b"boot/bcd", &[]);
    assert_eq!(got, b"BCD hive");
}
