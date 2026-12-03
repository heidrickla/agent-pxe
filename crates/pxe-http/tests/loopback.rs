//! The HTTP server against a raw client on 127.0.0.1. Bounds are configured in milliseconds;
//! every read has a bound.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use pxe_http::{
    Admission, Config, EventSink, HttpEvent, Intake, Report, ReportKind, Reports, Response, Server,
    Spawner, Stream, StreamEnd, Subject, spawn_thread,
};
use pxe_model::Mac;
use served_root::{Content, ContentRequest, Lookup, RootOptions, ServedRoot, Site};

const BOUND: Duration = Duration::from_secs(5);
const KNOWN: &str = "52-54-00-e2-e0-01";

/// A root on this host, allowed on a development host: these tests run on Windows too.
fn dev_root(path: impl AsRef<std::path::Path>) -> std::io::Result<ServedRoot> {
    ServedRoot::with_options(
        path,
        RootOptions {
            allow_unconfined_dev_host: true,
        },
    )
}

struct Events(Mutex<Sender<HttpEvent>>);

impl EventSink for Events {
    fn emit(&self, event: HttpEvent) {
        let _ = self.0.lock().unwrap().send(event);
    }
}

/// A fixed menu source: the known MAC gets its job's document, any other well-formed MAC the
/// standing menu, and a malformed MAC no route.
struct Menus;

impl Content for Menus {
    fn lookup(&self, request: &ContentRequest<'_>) -> Lookup {
        let [v1, boot, mac, leaf] = request.components else {
            return Lookup::Pass;
        };
        if v1 != "v1" || boot != "boot" || leaf != "menu" {
            return Lookup::Pass;
        }
        let Ok(mac) = mac.parse::<Mac>() else {
            return Lookup::NotFound;
        };
        let uuid = request
            .query
            .iter()
            .find(|(k, _)| k == "uuid")
            .map_or("-", |(_, v)| v.as_str());
        let doc = if mac.to_string() == KNOWN.replace('-', ":") {
            format!("pxe-wire 1\n# job menu for {mac} uuid {uuid}\n")
        } else {
            "pxe-wire 1\n# standing menu\n".to_owned()
        };
        Lookup::Document {
            bytes: doc.into_bytes(),
            content_type: "text/plain; charset=utf-8",
        }
    }
}

/// A stored report: kind, subject, body and how it ended.
type Received = (ReportKind, Subject, Vec<u8>, StreamEnd);

/// Collects every report; a log stream is capped at `log_cap` octets.
#[derive(Default)]
struct Store {
    log_cap: u64,
    /// What every stream's intake says is left of its job's life.
    job_left: Option<Duration>,
    /// How long each chunk takes to store: a slow disk.
    chunk_work: Option<Duration>,
    /// How long finishing a report takes.
    finish_work: Option<Duration>,
    received: Mutex<Vec<Received>>,
}

struct Take {
    report: Report,
    data: Vec<u8>,
    store: Arc<Store>,
}

impl Intake for Take {
    fn chunk(&mut self, data: &[u8]) -> Result<(), u16> {
        if let Some(work) = self.store.chunk_work {
            // Simulated storage work: one bounded wait per chunk, no condition polled.
            let (_keep, never) = channel::<()>();
            let _ = never.recv_timeout(work);
        }
        self.data.extend_from_slice(data);
        if self.report.kind == ReportKind::Log && self.data.len() as u64 > self.store.log_cap {
            return Err(413);
        }
        Ok(())
    }

    fn finish(self: Box<Self>, end: StreamEnd) -> Response {
        if let Some(work) = self.store.finish_work {
            // Simulated storage work: one bounded wait, no condition polled.
            let (_keep, never) = channel::<()>();
            let _ = never.recv_timeout(work);
        }
        let body = if self.report.kind == ReportKind::Disks {
            b"proceed".to_vec()
        } else {
            b"ok".to_vec()
        };
        self.store.received.lock().unwrap().push((
            self.report.kind,
            self.report.subject.clone(),
            self.data,
            end,
        ));
        Response {
            status: 200,
            content_type: "text/plain",
            body,
        }
    }
}

struct Reporting(Arc<Store>);

impl Reports for Reporting {
    fn open(&self, report: &Report) -> Result<Box<dyn Intake>, u16> {
        if report.subject == Subject::Job("refused".into()) {
            return Err(403);
        }
        Ok(Box::new(Take {
            report: report.clone(),
            data: Vec::new(),
            store: self.0.clone(),
        }))
    }

    fn open_stream(&self, report: &Report) -> Result<Stream, u16> {
        Ok(Stream {
            intake: self.open(report)?,
            life: self.0.job_left.unwrap_or(Duration::from_hours(1)),
        })
    }
}

struct Harness {
    addr: SocketAddr,
    events: Receiver<HttpEvent>,
    store: Arc<Store>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: tempfile::TempDir,
    data: Vec<u8>,
}

impl Harness {
    /// The next event of interest, skipping `Served`, waiting at most `BOUND` in all.
    fn event(&self) -> HttpEvent {
        let deadline = std::time::Instant::now() + BOUND;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self
                .events
                .recv_timeout(left)
                .expect("an event within the bound")
            {
                HttpEvent::Served { .. } => {}
                other => return other,
            }
        }
    }

    fn served(&self) -> HttpEvent {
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

fn config() -> Config {
    Config {
        header_timeout: Duration::from_millis(1000),
        idle_timeout: Duration::from_millis(1000),
        write_timeout: Duration::from_millis(1000),
        stream_idle_timeout: Duration::from_millis(1000),
        max_connections: 8,
        ..Config::default()
    }
}

fn start(config: Config) -> Harness {
    start_with(config, None, None)
}

fn start_with(config: Config, job_left: Option<Duration>, chunk_work: Option<Duration>) -> Harness {
    start_store(config, job_left, chunk_work, None, None, None)
}

fn start_store(
    config: Config,
    job_left: Option<Duration>,
    chunk_work: Option<Duration>,
    finish_work: Option<Duration>,
    spawn: Option<Arc<Spawner>>,
    admit: Option<Arc<Admission>>,
) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let payloads = dir.path().join("payloads");
    fs::create_dir_all(payloads.join("debian")).unwrap();
    let data: Vec<u8> = (0..1000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    fs::write(payloads.join("debian/linux"), &data).unwrap();
    fs::write(dir.path().join("secret"), b"SECRET").unwrap();
    let site = Site::new(Arc::new(Menus))
        .mount("p", dev_root(&payloads).unwrap())
        .unwrap();
    let store = Arc::new(Store {
        log_cap: 1 << 20,
        job_left,
        chunk_work,
        finish_work,
        ..Store::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = channel();
    let server = Server::new(
        listener,
        Arc::new(site),
        Arc::new(Reporting(store.clone())),
        config,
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
        store,
        stop,
        thread: Some(thread),
        dir,
        data,
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn connect(h: &Harness) -> TcpStream {
    let s = TcpStream::connect(h.addr).unwrap();
    s.set_read_timeout(Some(BOUND)).unwrap();
    s.set_write_timeout(Some(BOUND)).unwrap();
    s
}

fn read_line(s: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = s.read(&mut b).expect("a reply within the bound");
        assert_eq!(n, 1, "connection closed mid-line");
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    String::from_utf8(line)
        .unwrap()
        .trim_end_matches('\r')
        .to_owned()
}

/// Reads one response; `head_only` for HEAD.
fn read_reply(s: &mut TcpStream, head_only: bool) -> Reply {
    let status_line = read_line(s);
    let status: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    assert!(status_line.starts_with("HTTP/1.1 "), "{status_line}");
    let mut headers = Vec::new();
    loop {
        let line = read_line(s);
        if line.is_empty() {
            break;
        }
        let (n, v) = line.split_once(':').unwrap();
        headers.push((n.to_owned(), v.trim().to_owned()));
    }
    let mut reply = Reply {
        status,
        headers,
        body: Vec::new(),
    };
    if status == 100 {
        return reply;
    }
    if !head_only {
        let len: usize = reply.header("content-length").unwrap().parse().unwrap();
        reply.body = vec![0u8; len];
        s.read_exact(&mut reply.body).unwrap();
    }
    reply
}

fn send(s: &mut TcpStream, text: &str) {
    s.write_all(text.as_bytes()).unwrap();
}

fn get(h: &Harness, path: &str, extra: &str) -> Reply {
    let mut s = connect(h);
    send(
        &mut s,
        &format!("GET {path} HTTP/1.1\r\nHost: t\r\n{extra}\r\n"),
    );
    read_reply(&mut s, false)
}

/// Whether the server closed the connection (EOF or reset) within the bound.
fn closed(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) => {
                return matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                );
            }
        }
    }
}

#[test]
fn full_get_with_validators() {
    let h = start(config());
    let r = get(&h, "/p/debian/linux", "");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, h.data);
    assert_eq!(r.header("content-length"), Some("1000"));
    assert_eq!(r.header("accept-ranges"), Some("bytes"));
    let etag = r.header("etag").unwrap();
    assert!(etag.starts_with('"') && etag.ends_with('"') && !etag.starts_with("W/"));
    assert!(r.header("last-modified").unwrap().ends_with(" GMT"));
    assert!(r.header("date").is_some());
    assert!(matches!(
        h.served(),
        HttpEvent::Served {
            status: 200,
            bytes: 1000,
            ..
        }
    ));
}

#[test]
fn head_has_the_headers_and_no_body() {
    let h = start(config());
    let mut s = connect(&h);
    send(&mut s, "HEAD /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n");
    let r = read_reply(&mut s, true);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length"), Some("1000"));
    // The next response on the connection starts right after the head.
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nRange: bytes=0-0\r\n\r\n",
    );
    let r = read_reply(&mut s, false);
    assert_eq!((r.status, r.body.len()), (206, 1));
}

#[test]
fn single_ranges_get_206() {
    let h = start(config());
    for (range, start, end) in [
        ("bytes=0-99", 0, 99),
        ("bytes=100-", 100, 999),
        ("bytes=-10", 990, 999),
    ] {
        let r = get(&h, "/p/debian/linux", &format!("Range: {range}\r\n"));
        assert_eq!(r.status, 206, "{range}");
        assert_eq!(
            r.header("content-range").unwrap(),
            format!("bytes {start}-{end}/1000")
        );
        assert_eq!(r.body, &h.data[start..=end]);
    }
}

#[test]
fn several_ranges_get_the_whole_file() {
    let h = start(config());
    let r = get(&h, "/p/debian/linux", "Range: bytes=0-9,20-29\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, h.data);
}

#[test]
fn unsatisfiable_range_gets_416() {
    let h = start(config());
    let r = get(&h, "/p/debian/linux", "Range: bytes=5000-\r\n");
    assert_eq!(r.status, 416);
    assert_eq!(r.header("content-range"), Some("bytes */1000"));
}

#[test]
fn if_range_mismatch_gets_200_and_a_match_206() {
    let h = start(config());
    let etag = get(&h, "/p/debian/linux", "")
        .header("etag")
        .unwrap()
        .to_owned();
    let r = get(
        &h,
        "/p/debian/linux",
        "Range: bytes=0-9\r\nIf-Range: \"stale\"\r\n",
    );
    assert_eq!((r.status, r.body.len()), (200, 1000));
    let r = get(
        &h,
        "/p/debian/linux",
        &format!("Range: bytes=0-9\r\nIf-Range: {etag}\r\n"),
    );
    assert_eq!((r.status, r.body.len()), (206, 10));
}

#[test]
fn keep_alive_across_three_requests() {
    let h = start(config());
    let mut s = connect(&h);
    for i in 0..3 {
        send(
            &mut s,
            &format!("GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nRange: bytes={i}-{i}\r\n\r\n"),
        );
        let r = read_reply(&mut s, false);
        assert_eq!(r.status, 206);
        assert_eq!(r.body, &h.data[i..=i]);
    }
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let r = read_reply(&mut s, false);
    assert_eq!(r.header("connection"), Some("close"));
    assert!(closed(&mut s), "Connection: close is honored");
}

#[test]
fn http_1_0_closes_after_the_response() {
    let h = start(config());
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.0\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 200);
    assert!(closed(&mut s));
}

#[test]
fn oversized_headers_get_431() {
    let h = start(config());
    let r = get(
        &h,
        "/p/debian/linux",
        &format!("X-Big: {}\r\n", "a".repeat(9000)),
    );
    assert_eq!(r.status, 431);
}

#[test]
fn malformed_and_unsupported_requests() {
    let h = start(config());
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.1\r\nBad Header\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 400);
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/2.0\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 505);
    let mut s = connect(&h);
    send(&mut s, "GET /a%zz HTTP/1.1\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 400);
}

#[test]
fn traversal_and_encoded_traversal_are_refused() {
    let h = start(config());
    for path in [
        "/p/../secret",
        "/p/%2e%2e/secret",
        "/p/%2E%2E%2Fsecret",
        "/p/debian/..%5c..%5csecret",
        "/p/C:secret",
        "/p/%00",
    ] {
        let r = get(&h, path, "");
        assert_eq!(r.status, 403, "{path}");
        assert!(!r.body.windows(6).any(|w| w == b"SECRET"));
    }
    assert_eq!(
        get(&h, "/secret", "").status,
        404,
        "nothing is mounted at the top"
    );
    assert_eq!(
        get(&h, "/p/debian", "").status,
        404,
        "no directory listings"
    );
}

#[test]
fn bodiless_post_outside_the_reporting_routes_gets_405() {
    let h = start(config());
    for (method, path, allow) in [
        ("POST", "/p/debian/linux", "GET, HEAD"),
        ("DELETE", "/p/debian/linux", "GET, HEAD"),
        ("POST", "/v1/jobs/j/log", "PUT"),
        ("PUT", "/v1/jobs/j/disks", "POST"),
    ] {
        let mut s = connect(&h);
        send(
            &mut s,
            &format!("{method} {path} HTTP/1.1\r\nHost: t\r\n\r\n"),
        );
        let r = read_reply(&mut s, false);
        assert_eq!(r.status, 405, "{method} {path}");
        assert_eq!(r.header("allow"), Some(allow));
    }
}

#[test]
fn bodies_on_other_routes_get_400_and_chunked_on_capped_routes_411() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi",
    );
    assert_eq!(read_reply(&mut s, false).status, 400);
    let mut s = connect(&h);
    send(
        &mut s,
        &format!(
            "POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"
        ),
    );
    assert_eq!(read_reply(&mut s, false).status, 411);
    let mut s = connect(&h);
    send(
        &mut s,
        &format!("POST /v1/boot/{KNOWN}/event HTTP/1.1\r\n\r\n"),
    );
    assert_eq!(read_reply(&mut s, false).status, 411);
    let mut s = connect(&h);
    send(
        &mut s,
        &format!(
            "POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi"
        ),
    );
    assert_eq!(read_reply(&mut s, false).status, 400);
    let mut s = connect(&h);
    send(
        &mut s,
        "PUT /v1/jobs/j/log HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 400);
}

#[test]
fn a_body_over_its_route_cap_is_refused() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        &format!("POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nContent-Length: 4097\r\n\r\n"),
    );
    let r = read_reply(&mut s, false);
    assert_eq!(r.status, 413);
    assert!(closed(&mut s));
    let mut s = connect(&h);
    let body = "e".repeat(4096);
    send(
        &mut s,
        &format!("POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nContent-Length: 4096\r\n\r\n{body}"),
    );
    assert_eq!(
        read_reply(&mut s, false).status,
        200,
        "the cap itself is allowed"
    );
    assert!(
        h.store
            .received
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.2.len() <= 4096)
    );
}

#[test]
fn reports_are_delivered_and_answered() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        "POST /v1/jobs/j1/disks?nonce=n HTTP/1.1\r\nContent-Length: 5\r\n\r\nsda 1",
    );
    let r = read_reply(&mut s, false);
    assert_eq!((r.status, r.body.as_slice()), (200, &b"proceed"[..]));
    let mut s = connect(&h);
    send(
        &mut s,
        "POST /v1/jobs/refused/phone-home HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert_eq!(read_reply(&mut s, false).status, 403);
    let got = h.store.received.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, ReportKind::Disks);
    assert_eq!(got[0].2, b"sda 1");
}

#[test]
fn expect_100_continue_is_answered_before_the_body() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        "POST /v1/jobs/j1/phone-home HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 100);
    send(&mut s, "start");
    assert_eq!(read_reply(&mut s, false).status, 200);
}

#[test]
fn a_chunked_log_of_10000_lines_arrives_in_order() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 100);
    let mut body = Vec::new();
    for i in 0..10_000 {
        let line = format!("line {i}\n");
        body.extend_from_slice(format!("{:x};ext=1\r\n{line}\r\n", line.len()).as_bytes());
    }
    body.extend_from_slice(b"0\r\nTrailer-Field: x\r\n\r\n");
    s.write_all(&body).unwrap();
    let r = read_reply(&mut s, false);
    assert_eq!(r.status, 200);
    let got = h.store.received.lock().unwrap().clone();
    let (kind, subject, data, end) = &got[0];
    assert_eq!(
        (*kind, subject, *end),
        (
            ReportKind::Log,
            &Subject::Job("j1".into()),
            StreamEnd::Complete
        )
    );
    let text = String::from_utf8(data.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 10_000);
    assert!(
        lines
            .iter()
            .enumerate()
            .all(|(i, l)| *l == format!("line {i}"))
    );
    assert!(matches!(
        h.event(),
        HttpEvent::StreamEnded {
            kind: ReportKind::Log,
            end: StreamEnd::Complete,
            ..
        }
    ));
}

#[test]
fn a_log_past_its_job_cap_gets_413() {
    let h = start(config());
    let mut s = connect(&h);
    let chunk = "x".repeat(1 << 16);
    send(
        &mut s,
        "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    let mut status = None;
    for _ in 0..40 {
        if s.write_all(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes())
            .is_err()
        {
            break;
        }
    }
    if let Ok(r) =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read_reply(&mut s, false)))
    {
        status = Some(r.status);
    }
    assert_eq!(status, Some(413));
    assert!(matches!(
        h.event(),
        HttpEvent::StreamEnded {
            kind: ReportKind::Log,
            end: StreamEnd::Broken,
            ..
        }
    ));
}

#[test]
fn malformed_chunked_body_gets_400() {
    let h = start(config());
    let mut s = connect(&h);
    send(
        &mut s,
        "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhi\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 400);
    let mut s = connect(&h);
    send(
        &mut s,
        "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX",
    );
    assert_eq!(read_reply(&mut s, false).status, 400);
}

#[test]
fn menu_route_from_a_fixed_source() {
    let h = start(config());
    let r = get(
        &h,
        &format!("/v1/boot/{KNOWN}/menu?uuid=00112233-4455-6677-8899-aabbccddeeff&serial=S1"),
        "",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(
        r.body,
        b"pxe-wire 1\n# job menu for 52:54:00:e2:e0:01 uuid 00112233-4455-6677-8899-aabbccddeeff\n"
    );
    let r = get(&h, "/v1/boot/02-00-00-00-00-09/menu", "");
    assert_eq!(
        (r.status, r.body.as_slice()),
        (200, &b"pxe-wire 1\n# standing menu\n"[..]),
        "an unknown MAC gets the standing menu"
    );
    assert_eq!(
        get(&h, "/v1/boot/zz-00-00-00-00-09/menu", "").status,
        404,
        "a malformed MAC names no route"
    );
    assert_eq!(
        get(&h, "/v1/boot/52:54:00:e2:e0:01/menu", "").status,
        403,
        "a colon is refused by the path rules"
    );
    let r = get(
        &h,
        &format!("/v1/boot/{KNOWN}/menu"),
        "Range: bytes=0-9\r\n",
    );
    assert_eq!(
        (r.status, r.body.as_slice()),
        (206, &b"pxe-wire 1"[..]),
        "documents take ranges too"
    );
}

#[test]
fn slow_headers_are_closed_at_their_bound() {
    let mut cfg = config();
    cfg.header_timeout = Duration::from_millis(200);
    let h = start(cfg);
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n");
    assert!(matches!(h.event(), HttpEvent::HeaderTimeout { .. }));
    assert!(closed(&mut s));
    // A connection that sends nothing is bounded the same way.
    let mut silent = connect(&h);
    assert!(matches!(h.event(), HttpEvent::HeaderTimeout { .. }));
    assert!(closed(&mut silent));
}

#[test]
fn an_idle_keep_alive_is_closed_at_its_bound() {
    let mut cfg = config();
    cfg.idle_timeout = Duration::from_millis(200);
    let h = start(cfg);
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 200);
    assert!(matches!(h.event(), HttpEvent::IdleClosed { .. }));
    assert!(closed(&mut s));
}

#[test]
fn a_stalled_response_write_is_closed_at_its_bound() {
    let mut cfg = config();
    cfg.write_timeout = Duration::from_millis(200);
    let h = start(cfg);
    let big = h.dir.path().join("payloads/debian/big.iso");
    fs::File::create(&big).unwrap().set_len(256 << 20).unwrap();
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/big.iso HTTP/1.1\r\nHost: t\r\n\r\n");
    // The client reads nothing, so the server's write blocks until its bound.
    let event = h.event();
    assert!(
        matches!(event, HttpEvent::WriteFailed { ref path, .. } if path == "/p/debian/big.iso"),
        "{event:?}"
    );
    drop(s);
}

#[test]
fn a_silent_log_stream_is_closed_at_its_bound() {
    let mut cfg = config();
    cfg.stream_idle_timeout = Duration::from_millis(200);
    let h = start(cfg);
    let mut s = connect(&h);
    send(
        &mut s,
        "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfirst\n\r\n",
    );
    let event = h.event();
    assert!(
        matches!(
            event,
            HttpEvent::StreamEnded {
                kind: ReportKind::Log,
                end: StreamEnd::Idle,
                bytes: 6,
                ..
            }
        ),
        "{event:?}"
    );
    assert_eq!(read_reply(&mut s, false).status, 408);
    assert!(closed(&mut s));
    let got = h.store.received.lock().unwrap().clone();
    assert_eq!(
        (got[0].2.as_slice(), got[0].3),
        (&b"first\n"[..], StreamEnd::Idle)
    );
}

#[test]
fn connections_over_the_cap_get_503() {
    let mut cfg = config();
    cfg.max_connections = 1;
    let h = start(cfg);
    let mut first = connect(&h);
    send(
        &mut first,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n",
    );
    assert_eq!(read_reply(&mut first, false).status, 200);
    let mut second = connect(&h);
    assert_eq!(read_reply(&mut second, false).status, 503);
    assert!(matches!(h.event(), HttpEvent::Busy { .. }));
}

/// What the server did while the client sent `byte` once per `pace` without reading.
enum Trickle {
    /// The server answered; the reply is waiting.
    Answered,
    /// The server closed after this many sends.
    Closed(usize),
    /// Still open after `max` sends.
    Open,
}

/// Sends the next octet of `pattern` (cycled) each time `pace` passes with nothing from the
/// server, up to `max` sends. The wait is a read with a bound, so the loop ends on the
/// server's first word.
fn trickle(s: &mut TcpStream, pattern: &[u8], pace: Duration, max: usize) -> Trickle {
    s.set_read_timeout(Some(pace)).unwrap();
    let mut b = [0u8; 1];
    for sent in 0..max {
        match s.peek(&mut b) {
            Ok(0) => return Trickle::Closed(sent),
            Ok(_) => {
                s.set_read_timeout(Some(BOUND)).unwrap();
                return Trickle::Answered;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return Trickle::Closed(sent),
        }
        if s.write_all(&[pattern[sent % pattern.len()]]).is_err() {
            return Trickle::Closed(sent);
        }
    }
    Trickle::Open
}

#[test]
fn a_trickled_capped_body_ends_at_its_total_bound() {
    let mut cfg = config();
    cfg.idle_timeout = Duration::from_millis(300);
    let h = start(cfg);
    let mut s = connect(&h);
    send(
        &mut s,
        &format!("POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nContent-Length: 1000\r\n\r\n"),
    );
    // One octet per 100 ms never lets a single read wait out the 300 ms idle bound.
    match trickle(&mut s, b"x", Duration::from_millis(100), 40) {
        Trickle::Answered => assert_eq!(read_reply(&mut s, false).status, 408),
        Trickle::Closed(n) => panic!("closed without a reply after {n} octets"),
        Trickle::Open => panic!("still reading the body after 40 octets"),
    }
}

#[test]
fn blank_lines_between_requests_do_not_hold_a_connection_open() {
    let mut cfg = config();
    cfg.idle_timeout = Duration::from_millis(300);
    cfg.header_timeout = Duration::from_millis(300);
    let h = start(cfg);
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n");
    assert_eq!(read_reply(&mut s, false).status, 200);
    // Empty lines before a request line are skipped, but they do not restart the wait.
    assert!(
        matches!(
            trickle(&mut s, b"\n", Duration::from_millis(100), 40),
            Trickle::Closed(_)
        ),
        "still open after 40 empty lines"
    );
}

#[test]
fn stop_ends_the_accept_loop_without_a_wake_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(
        listener,
        Arc::new(Site::new(Arc::new(Menus))),
        Arc::new(Reporting(Arc::new(Store::default()))),
        config(),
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
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(BOUND)).unwrap();
    send(
        &mut s,
        "GET /v1/boot/52-54-00-e2-e0-01/menu HTTP/1.1\r\nHost: t\r\n\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 200);
    stop.store(true, Ordering::SeqCst);
    assert_eq!(
        done.recv_timeout(BOUND),
        Ok(true),
        "run returned after stop"
    );
}

#[test]
fn a_body_on_any_route_but_a_reporting_one_gets_400() {
    // The body rule comes after the path is classified and before the method check: a body
    // on a file path is 400 whatever the method; on a reporting path with the wrong method
    // it is that path's 405.
    let h = start(config());
    for (method, path, status) in [
        ("POST", "/p/debian/linux", 400),
        ("DELETE", "/p/debian/linux", 400),
        ("PUT", "/p/debian/linux", 400),
        ("GET", "/p/debian/linux", 400),
        ("POST", "/v1/jobs/j/log", 405),
        ("GET", "/v1/jobs/j/log", 405),
    ] {
        let mut s = connect(&h);
        send(
            &mut s,
            &format!("{method} {path} HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nhi"),
        );
        assert_eq!(read_reply(&mut s, false).status, status, "{method} {path}");
    }
}

#[test]
fn a_trickled_stream_ends_at_its_job_life_or_the_maximum() {
    for (max_transfer, job_left) in [
        (Duration::from_millis(600), None),
        (Duration::from_secs(3600), Some(Duration::from_millis(600))),
    ] {
        let mut cfg = config();
        cfg.stream_idle_timeout = Duration::from_millis(300);
        cfg.max_transfer = max_transfer;
        let h = start_with(cfg, job_left, None);
        let mut s = connect(&h);
        send(
            &mut s,
            "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        // A well-formed stream, one octet per 100 ms: never silent for 300 ms.
        match trickle(&mut s, b"1\r\nx\r\n", Duration::from_millis(100), 60) {
            Trickle::Answered => assert_eq!(read_reply(&mut s, false).status, 408),
            Trickle::Closed(n) => panic!("closed without a reply after {n} octets"),
            Trickle::Open => panic!("still streaming after 60 octets"),
        }
        let event = h.event();
        assert!(
            matches!(
                event,
                HttpEvent::StreamEnded {
                    kind: ReportKind::Log,
                    end: StreamEnd::Expired,
                    ..
                }
            ),
            "{event:?}"
        );
    }
}

#[test]
fn a_slowly_read_response_ends_at_its_total_bound() {
    let mut cfg = config();
    cfg.write_timeout = Duration::from_millis(1000);
    cfg.min_rate = 32 << 20;
    let h = start(cfg);
    let big = h.dir.path().join("payloads/debian/big.iso");
    fs::File::create(&big).unwrap().set_len(64 << 20).unwrap();
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/big.iso HTTP/1.1\r\nHost: t\r\n\r\n");
    // 256 KiB per 50 ms keeps every write moving (each may wait 1 s) but the whole 64 MiB
    // would take 13 s; the bound is 1 s plus 2 s at 32 MiB/s.
    let mut buf = vec![0u8; 256 << 10];
    let mut taken = 0usize;
    for _ in 0..100 {
        match h.events.recv_timeout(Duration::from_millis(50)) {
            Ok(HttpEvent::WriteFailed { path, .. }) => {
                assert_eq!(path, "/p/debian/big.iso");
                assert!(taken < 32 << 20, "{taken} octets read");
                return;
            }
            Ok(other) => panic!("{other:?}"),
            Err(_) => {}
        }
        match s.read(&mut buf) {
            Ok(n) => taken += n,
            Err(e) => panic!("{e}"),
        }
    }
    panic!("the response was still being written after 100 reads ({taken} octets)");
}

#[test]
fn a_bodiless_get_on_a_reporting_route_gets_405() {
    let h = start(config());
    for (method, path, allow) in [
        ("GET", "/v1/jobs/j/log", "PUT"),
        ("HEAD", "/v1/jobs/j/log", "PUT"),
        ("GET", "/v1/boot/52-54-00-e2-e0-01/event", "POST"),
    ] {
        let mut s = connect(&h);
        send(
            &mut s,
            &format!("{method} {path} HTTP/1.1\r\nHost: t\r\n\r\n"),
        );
        let r = read_reply(&mut s, method == "HEAD");
        assert_eq!(r.status, 405, "{method} {path}");
        assert_eq!(r.header("allow"), Some(allow), "{method} {path}");
    }
}

#[test]
fn a_file_truncated_while_served_closes_the_connection_with_an_error() {
    let h = start(config());
    let big = h.dir.path().join("payloads/debian/big.iso");
    fs::File::create(&big).unwrap().set_len(64 << 20).unwrap();
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/big.iso HTTP/1.1\r\nHost: t\r\n\r\n");
    // The status line comes after the open, so the server holds the file from here.
    assert_eq!(read_line(&mut s), "HTTP/1.1 200 OK");
    fs::OpenOptions::new()
        .write(true)
        .open(&big)
        .unwrap()
        .set_len(0)
        .unwrap();
    let mut buf = vec![0u8; 1 << 20];
    let mut taken = 0usize;
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => taken += n,
            Err(e) => panic!("still open after {taken} octets: {e}"),
        }
    }
    assert!(taken < 64 << 20, "{taken}");
    let event = h.event();
    assert!(
        matches!(event, HttpEvent::WriteFailed { ref path, .. } if path == "/p/debian/big.iso"),
        "{event:?}"
    );
}

#[test]
fn a_buffered_stream_still_ends_at_its_bound() {
    let mut cfg = config();
    cfg.max_transfer = Duration::from_millis(500);
    // The whole stream arrives in one write and waits in the server's buffer; each chunk
    // takes 200 ms to store, so the buffer is still being drained after the bound.
    let h = start_with(cfg, None, Some(Duration::from_millis(200)));
    let mut s = connect(&h);
    let mut body = String::new();
    for _ in 0..10 {
        body.push_str("1\r\nx\r\n");
    }
    send(
        &mut s,
        &format!(
            "PUT /v1/jobs/j1/log HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{body}0\r\n\r\n"
        ),
    );
    assert_eq!(read_reply(&mut s, false).status, 408);
}

/// Out of descriptors, accept fails while the connection stays queued: the listener reports
/// each failure, retries at its poll bound rather than spinning, still sees stop, and serves
/// the queued connection once descriptors are back. The limit is per process, so this runs
/// only where each test has its own process (nextest).
#[cfg(target_os = "linux")]
#[test]
fn accept_out_of_descriptors_is_reported_and_retried_at_the_poll_bound() {
    use rustix::net::{AddressFamily, SocketType, connect, socket};
    use rustix::process::{Resource, getrlimit, setrlimit};
    if std::env::var("NEXTEST_EXECUTION_MODE").as_deref() != Ok("process-per-test") {
        eprintln!("SKIPPED: lowers the process descriptor limit; run under nextest");
        return;
    }
    let h = start(config());
    // The client's socket exists before the limit falls; it connects after, so the server
    // meets the queued connection with no descriptor to take it.
    let client = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    let old = getrlimit(Resource::Nofile);
    // A limit of one: descriptor 0 (stdin, null under nextest) is taken, so accept has no
    // descriptor left, while poll on one descriptor stays within the limit.
    let mut none = old;
    none.current = Some(1);
    setrlimit(Resource::Nofile, none).unwrap();
    connect(&client, &h.addr).unwrap();
    let mut s = TcpStream::from(client);
    s.set_read_timeout(Some(BOUND)).unwrap();
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    // Failures over 1.5 s at a 250 ms poll bound: a handful, never a spin.
    let window = std::time::Instant::now() + Duration::from_millis(1500);
    let mut failures = 0;
    loop {
        let left = window.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match h.events.recv_timeout(left) {
            Ok(HttpEvent::AcceptFailed { .. }) => failures += 1,
            Ok(HttpEvent::ListenerFailed { message }) => {
                setrlimit(Resource::Nofile, old).unwrap();
                panic!("the listener ended: {message}");
            }
            Ok(_) | Err(_) => {}
        }
    }
    setrlimit(Resource::Nofile, old).unwrap();
    assert!(
        (2..=8).contains(&failures),
        "{failures} accept failures in 1.5 s"
    );
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap();
    assert!(
        reply.starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&reply)
    );
}

#[test]
fn a_server_with_a_bad_config_is_never_built() {
    let build = |config: Config| {
        Server::new(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            Arc::new(Site::new(Arc::new(Menus))),
            Arc::new(Reporting(Arc::new(Store::default()))),
            config,
            Arc::new(Events(Mutex::new(channel().0))),
        )
    };
    assert!(build(config()).is_ok());
    for bad in [
        Config {
            min_rate: 0,
            ..config()
        },
        Config {
            max_connections: 0,
            ..config()
        },
        Config {
            write_timeout: Duration::ZERO,
            ..config()
        },
    ] {
        assert!(build(bad).is_err());
    }
}

/// Everything left on a connection the server has closed after a final response.
fn rest(s: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return rest,
            Ok(n) => rest.extend_from_slice(&buf[..n]),
        }
    }
}

/// Every response path, for GET and HEAD: on a kept connection the next response starts
/// exactly where this one's framing says it ends; on a closed one nothing follows it. A
/// response to HEAD carries no body octets on any status.
#[test]
fn every_response_is_framed_for_the_one_after_it() {
    let h = start(config());
    let probe = "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n";
    let kept = [
        ("GET /p/debian/linux", "", 200),
        ("HEAD /p/debian/linux", "", 200),
        ("GET /p/debian/linux", "Range: bytes=0-9\r\n", 206),
        ("HEAD /p/debian/linux", "Range: bytes=0-9\r\n", 206),
        ("GET /p/debian/linux", "Range: bytes=5000-\r\n", 416),
        ("HEAD /p/debian/linux", "Range: bytes=5000-\r\n", 416),
        ("GET /missing", "", 404),
        ("HEAD /missing", "", 404),
        (
            &format!("POST /v1/boot/{KNOWN}/event"),
            "Content-Length: 2\r\n",
            200,
        ),
    ];
    for (line, extra, status) in kept {
        let head_only = line.starts_with("HEAD");
        let body = if line.starts_with("POST") { "hi" } else { "" };
        let mut s = connect(&h);
        send(
            &mut s,
            &format!("{line} HTTP/1.1\r\nHost: t\r\n{extra}\r\n{body}{probe}"),
        );
        let reply = read_reply(&mut s, head_only);
        assert_eq!(reply.status, status, "{line} {extra}");
        if head_only {
            assert!(
                reply.header("content-length").is_some_and(|l| l != "0"),
                "HEAD keeps the length GET would have: {line} {extra}"
            );
        }
        let next = read_reply(&mut s, false);
        assert_eq!(next.status, 200, "the response after {line} {extra}");
        assert_eq!(next.body.len(), 1000, "the response after {line} {extra}");
    }
    let big = format!("X-Big: {}\r\n", "a".repeat(9000));
    let closing = [
        ("GET /v1/jobs/j/log HTTP/1.1", String::new(), 405),
        ("HEAD /v1/jobs/j/log HTTP/1.1", String::new(), 405),
        ("DELETE /p/debian/linux HTTP/1.1", String::new(), 405),
        (
            "GET /p/debian/linux HTTP/1.1",
            "Bad Header\r\n".to_owned(),
            400,
        ),
        (
            "HEAD /p/debian/linux HTTP/1.1",
            "Bad Header\r\n".to_owned(),
            400,
        ),
        ("HEAD /a/../b HTTP/1.1", String::new(), 403),
        (
            "POST /v1/jobs/j/disks HTTP/1.1",
            "Transfer-Encoding: chunked\r\n".to_owned(),
            411,
        ),
        (
            "POST /v1/jobs/j/disks HTTP/1.1",
            "Content-Length: 999999999\r\n".to_owned(),
            413,
        ),
        ("GET /p/debian/linux HTTP/2.0", String::new(), 505),
        ("HEAD /p/debian/linux HTTP/2.0", String::new(), 505),
        ("GET /p/debian/linux HTTP/1.1", big.clone(), 431),
        ("HEAD /p/debian/linux HTTP/1.1", big, 431),
    ];
    for (line, extra, status) in closing {
        let head_only = line.starts_with("HEAD");
        let mut s = connect(&h);
        send(&mut s, &format!("{line}\r\nHost: t\r\n{extra}\r\n"));
        let reply = read_reply(&mut s, head_only);
        assert_eq!(reply.status, status, "{line}");
        assert_eq!(rest(&mut s), b"", "octets after the {status} to {line}");
    }
    // The busy 503 goes out the same way.
    drop(h);
    let mut cfg = config();
    cfg.max_connections = 1;
    let h = start(cfg);
    let mut first = connect(&h);
    send(&mut first, probe);
    assert_eq!(read_reply(&mut first, false).status, 200);
    // Sent before any request is read, so the method is unknown: no body for any method.
    let mut second = connect(&h);
    let busy = read_reply(&mut second, true);
    assert_eq!(busy.status, 503);
    assert_eq!(busy.header("content-length"), Some("0"));
    assert_eq!(rest(&mut second), b"", "octets after the 503");
}

/// A store call (the last chunk, or the finish) that returns after the body's end: the
/// report gets the timeout outcome and the connection closes, never a 200.
#[test]
fn a_store_that_crosses_the_end_gets_the_timeout_not_a_200() {
    for (chunk_work, finish_work) in [
        (Some(Duration::from_millis(600)), None),
        (None, Some(Duration::from_millis(600))),
    ] {
        let mut cfg = config();
        cfg.max_transfer = Duration::from_millis(500);
        let h = start_store(cfg, None, chunk_work, finish_work, None, None);
        let mut s = connect(&h);
        send(
            &mut s,
            &format!(
                "POST /v1/boot/{KNOWN}/event HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n\r\nx"
            ),
        );
        let reply = read_reply(&mut s, false);
        assert_eq!(
            reply.status, 408,
            "chunk {chunk_work:?} finish {finish_work:?}"
        );
        assert!(closed(&mut s), "the connection closes after the timeout");
        // The store was told the report ended, whichever call crossed the end.
        let received = h.store.received.lock().unwrap();
        assert_eq!(
            received.len(),
            1,
            "chunk {chunk_work:?} finish {finish_work:?}"
        );
        assert_eq!(received[0].2, b"x");
    }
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
fn a_connection_whose_thread_cannot_be_made_is_closed_and_frees_its_slot() {
    let mut cfg = config();
    cfg.max_connections = 1;
    let h = start_store(cfg, None, None, None, Some(refusing_once()), None);
    let mut s = connect(&h);
    send(&mut s, "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(closed(&mut s), "the connection without a thread is closed");
    assert!(matches!(h.event(), HttpEvent::SpawnFailed { .. }));
    // At a cap of one, a slot still held would get this connection a 503; a dead listener
    // would get it nothing.
    let r = get(&h, "/p/debian/linux", "Connection: close\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, h.data);
}

#[test]
fn a_peer_the_admission_refuses_is_closed_unanswered_and_an_admitted_one_is_served() {
    let open = Arc::new(AtomicBool::new(false));
    let gate = open.clone();
    let admit: Arc<Admission> = Arc::new(move |_peer: SocketAddr, _| gate.load(Ordering::SeqCst));
    let h = start_store(config(), None, None, None, None, Some(admit));
    let mut s = connect(&h);
    // The write may fail once the server has closed; what counts is that nothing comes back.
    let _ = s.write_all(b"GET /p/debian/linux HTTP/1.1\r\nHost: t\r\n\r\n");
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    assert!(got.is_empty(), "a refused peer reads no byte: {got:?}");
    assert!(
        h.events.recv_timeout(Duration::from_millis(200)).is_err(),
        "a refused connection serves nothing"
    );
    // The read above ends only once the listener has refused, so the gate opens after it.
    open.store(true, Ordering::SeqCst);
    let r = get(&h, "/p/debian/linux", "Connection: close\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, h.data);
}

#[test]
fn a_kept_alive_connection_asks_admission_again_before_the_next_response() {
    let open = Arc::new(AtomicBool::new(true));
    let gate = open.clone();
    let admit: Arc<Admission> = Arc::new(move |_peer: SocketAddr, _| gate.load(Ordering::SeqCst));
    let h = start_store(config(), None, None, None, None, Some(admit));
    let mut s = connect(&h);
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nRange: bytes=0-0\r\n\r\n",
    );
    assert_eq!(read_reply(&mut s, false).status, 206);
    // Refused between two requests on the same connection: the second gets no byte.
    open.store(false, Ordering::SeqCst);
    send(
        &mut s,
        "GET /p/debian/linux HTTP/1.1\r\nHost: t\r\nRange: bytes=1-1\r\n\r\n",
    );
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    assert!(got.is_empty(), "nothing after the refusal: {got:?}");
    assert_eq!(
        h.event(),
        HttpEvent::Refused {
            peer: s.local_addr().unwrap()
        }
    );
}
