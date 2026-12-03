//! The connection loop: a thread per connection under a cap, keep-alive, bounded reads and
//! writes, and the events each bound produces.
//!
//! Every wait has an absolute end set when the operation starts (a head, a body, a response),
//! and each read or write is given the time left; a per-read bound only adds a shorter limit
//! on silence. A peer that trickles therefore cannot stretch an operation past its end.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use rustix::event::{PollFd, PollFlags, Timespec};
use served_root::{Resource, Site, normalize};

use crate::date::http_date;
use crate::range::{RangeAnswer, evaluate};
use crate::report::{
    Intake, Report, ReportKind, Reports, Response, RouteMatch, StreamEnd, Subject, classify,
    method_check, reason,
};
use crate::request::{Head, HeadError, MAX_HEAD, Version, parse_head, split_target};

/// Bounds and caps (SPEC HTTP and Waits and bounds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// From the first octet of a request (or the connection) to the end of its head.
    pub header_timeout: Duration,
    /// Between requests on a kept-alive connection; also the base bound of a capped body and
    /// the longest silence within one.
    pub idle_timeout: Duration,
    /// Each write of a response, and the base bound of a whole response.
    pub write_timeout: Duration,
    /// The longest silence within a streamed body (log and capture).
    pub stream_idle_timeout: Duration,
    /// The longest any one operation (a head, a body, a stream, a response) may last; a
    /// stream lasts this long when its intake names no sooner end.
    pub max_transfer: Duration,
    /// The slowest whole transfer, in octets per second: a capped body and a response each
    /// end at their base bound plus their size at this rate.
    pub min_rate: u64,
    /// Connections served at once; more get 503.
    pub max_connections: usize,
}

/// A configuration value outside its stated range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The ranges SPEC states for the HTTP bounds.
const TIMEOUT_RANGE: (Duration, Duration) = (Duration::from_millis(1), Duration::from_hours(1));
const TRANSFER_RANGE: (Duration, Duration) =
    (Duration::from_millis(1), Duration::from_hours(7 * 24));
const RATE_RANGE: (u64, u64) = (16 * 1024, 1024 * 1024 * 1024);

impl Config {
    /// Checks every value against its range; nothing is clamped.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let durations = [
            ("header_timeout", self.header_timeout, TIMEOUT_RANGE),
            ("idle_timeout", self.idle_timeout, TIMEOUT_RANGE),
            ("write_timeout", self.write_timeout, TIMEOUT_RANGE),
            (
                "stream_idle_timeout",
                self.stream_idle_timeout,
                TIMEOUT_RANGE,
            ),
            ("max_transfer", self.max_transfer, TRANSFER_RANGE),
        ];
        for (name, value, (low, high)) in durations {
            if value < low || value > high {
                return Err(ConfigError(format!(
                    "{name} {value:?} is outside {low:?} to {high:?}"
                )));
            }
        }
        let (low, high) = RATE_RANGE;
        if self.min_rate < low || self.min_rate > high {
            return Err(ConfigError(format!(
                "min_rate {} is outside {low} to {high} octets per second",
                self.min_rate
            )));
        }
        if self.max_connections == 0 {
            return Err(ConfigError("max_connections is zero".to_owned()));
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            header_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            stream_idle_timeout: Duration::from_secs(300),
            max_transfer: Duration::from_hours(24),
            min_rate: 256 * 1024,
            max_connections: 64,
        }
    }
}

/// What the HTTP layer reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpEvent {
    /// A request answered (`http-fetch`).
    Served {
        peer: SocketAddr,
        method: String,
        path: String,
        status: u16,
        bytes: u64,
    },
    /// A head did not complete within its bound (`http-header-timeout`, counted).
    HeaderTimeout { peer: SocketAddr },
    /// A kept-alive connection closed after its idle bound (`http-idle`).
    IdleClosed { peer: SocketAddr },
    /// A response write failed or passed its bound (`http-error`).
    WriteFailed {
        peer: SocketAddr,
        path: String,
        message: String,
    },
    /// A streamed body ended (`log-stream-ended`, `capture-ended`).
    StreamEnded {
        peer: SocketAddr,
        kind: ReportKind,
        subject: Subject,
        end: StreamEnd,
        bytes: u64,
    },
    /// A connection refused at the cap (`http-busy`).
    Busy { peer: SocketAddr },
    /// The listener could not accept for want of descriptors or buffers; it waits its bound
    /// and tries again (`http-accept-failed`).
    AcceptFailed { message: String },
    /// The listener met an error it cannot continue from and stopped (`http-listener-failed`).
    ListenerFailed { message: String },
    /// No thread could be made for an accepted connection: the connection is closed, its
    /// slot is free again, and the listener waits its bound before it accepts again
    /// (`http-spawn-failed`).
    SpawnFailed { peer: SocketAddr, message: String },
    /// Admission refused the peer before a request on a kept-alive connection or before its
    /// response; the connection was closed with nothing sent (`http-refused`).
    Refused { peer: SocketAddr },
}

/// Where events go. `emit` is called from connection and transfer threads in the middle of
/// bounded operations, where it cannot itself be bounded without recursion: it must not
/// block (queue the event and return).
pub trait EventSink: Send + Sync {
    fn emit(&self, event: HttpEvent);
}

/// Starts a worker thread for `work`, or fails when the system cannot make one; the work
/// is dropped unrun on failure. The server's own is `std::thread::Builder::spawn`.
pub type Spawner = dyn Fn(Box<dyn FnOnce() + Send>) -> io::Result<()> + Send + Sync;

/// A thread from the standard library, failing rather than panicking when none can be made.
pub fn spawn_thread(work: Box<dyn FnOnce() + Send>) -> io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// Whether the server answers a peer now. Asked when a connection is accepted and by the
/// connection's one write function before every write to the wire, so no response, interim
/// response, busy answer or piece of a body reaches a peer it refuses; a refused peer's
/// connection is closed with nothing more sent. It is called on the listener and connection
/// threads, so it must not block (SPEC Calls that no bound covers): it is given the instant
/// it must answer by, and one that cannot decide by then refuses. The server's own admits
/// every peer.
pub type Admission = dyn Fn(SocketAddr, Instant) -> bool + Send + Sync;

/// Admits every peer.
pub fn admit_all(_peer: SocketAddr, _by: Instant) -> bool {
    true
}

/// How long the accept loop lets admission wait: it serves every client, so a miss in the
/// neighbour table may hold it only briefly.
const LISTENER_ADMISSION: Duration = Duration::from_millis(100);

/// An HTTP server on one listening socket.
pub struct Server {
    admit: Arc<Admission>,
    listener: TcpListener,
    shared: Arc<Shared>,
    spawn: Arc<Spawner>,
}

/// Counts a connection for as long as its work lives, run or dropped unrun.
struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What every connection reads.
struct Shared {
    site: Arc<Site>,
    reports: Arc<dyn Reports>,
    config: Config,
    events: Arc<dyn EventSink>,
    active: AtomicUsize,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server")
            .field("listener", &self.listener)
            .field("config", &self.shared.config)
            .finish_non_exhaustive()
    }
}

impl Server {
    pub fn new(
        listener: TcpListener,
        site: Arc<Site>,
        reports: Arc<dyn Reports>,
        config: Config,
        events: Arc<dyn EventSink>,
    ) -> Result<Server, ConfigError> {
        config.validate()?;
        Ok(Server {
            admit: Arc::new(admit_all),
            listener,
            shared: Arc::new(Shared {
                site,
                reports,
                config,
                events,
                active: AtomicUsize::new(0),
            }),
            spawn: Arc::new(spawn_thread),
        })
    }

    /// The same server, answering only peers `admit` lets through: a refused peer's
    /// connection is closed unread, with no response.
    #[must_use]
    pub fn with_admission(mut self, admit: Arc<Admission>) -> Server {
        self.admit = admit;
        self
    }

    /// The same server, making its connection threads with `spawn`.
    #[must_use]
    pub fn with_spawner(mut self, spawn: Arc<Spawner>) -> Server {
        self.spawn = spawn;
        self
    }

    /// Accepts until `stop` is set. The listener waits for a connection at most 250 ms at a
    /// time, so stop is seen within that bound whether or not anyone connects.
    pub fn run(&self, stop: &AtomicBool) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let poll = Timespec::try_from(POLL).map_err(io::Error::other)?;
        while !stop.load(Ordering::SeqCst) {
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&poll)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => {
                    let e = io::Error::from(e);
                    let message = e.to_string();
                    self.shared
                        .events
                        .emit(HttpEvent::ListenerFailed { message });
                    return Err(e);
                }
            }
            match self.listener.accept() {
                Ok((stream, _)) => self.accept(stream),
                Err(e) => match accept_error(&e) {
                    AcceptError::Nothing => {}
                    AcceptError::Resources => {
                        let message = e.to_string();
                        self.shared.events.emit(HttpEvent::AcceptFailed { message });
                        // The connection stays queued, so the listener stays readable: wait
                        // the listener's bound before trying again, then read the flag.
                        std::thread::sleep(POLL);
                    }
                    AcceptError::Fatal => {
                        let message = e.to_string();
                        self.shared
                            .events
                            .emit(HttpEvent::ListenerFailed { message });
                        return Err(e);
                    }
                },
            }
        }
        Ok(())
    }

    fn accept(&self, stream: TcpStream) {
        // The kernel completed the handshake; refused, the connection is closed before a
        // byte is read or written.
        let by = Instant::now() + LISTENER_ADMISSION;
        match stream.peer_addr() {
            Ok(peer) if (self.admit)(peer, by) => {}
            _ => return,
        }
        let Ok((link, peer)) = Link::accepted(stream, self.admit.clone()) else {
            return;
        };
        let config = self.shared.config;
        if self.shared.active.fetch_add(1, Ordering::SeqCst) >= config.max_connections {
            self.shared.active.fetch_sub(1, Ordering::SeqCst);
            // Answered on the listener thread with one non-blocking write, so the listener
            // never waits on a refused client: it gets the 503, or a reset if it had already
            // sent a request or its window is closed.
            self.shared.events.emit(HttpEvent::Busy { peer });
            let sent = emit(&mut Refusal(&link), Outgoing::Early(503));
            match sent.result {
                Err(e) if link::refused(&e) => {
                    self.shared.events.emit(HttpEvent::Refused { peer });
                }
                Err(e) => self.shared.events.emit(HttpEvent::WriteFailed {
                    peer,
                    path: String::new(),
                    message: e.to_string(),
                }),
                Ok(_) => {}
            }
            link.close_write();
            return;
        }
        let slot = Slot(self.shared.clone());
        let shared = self.shared.clone();
        let work = Box::new(move || {
            let _slot = slot;
            Connection::new(link, peer, shared).serve();
        });
        // A thread that cannot be made drops the work with its connection and its slot; the
        // listener reports it and waits its bound, as for a failed accept.
        if let Err(e) = (self.spawn)(work) {
            let message = e.to_string();
            self.shared
                .events
                .emit(HttpEvent::SpawnFailed { peer, message });
            std::thread::sleep(POLL);
        }
    }
}

/// A response head.
fn head_text(
    status: u16,
    content_type: &str,
    len: u64,
    headers: &[(&str, String)],
    close: bool,
) -> String {
    let mut text = format!(
        "HTTP/1.1 {status} {}\r\nDate: {}\r\nServer: agent-pxe\r\nContent-Length: {len}\r\nContent-Type: {content_type}\r\n",
        reason(status),
        http_date(SystemTime::now())
    );
    for (name, value) in headers {
        let _ = write!(text, "{name}: {value}\r\n");
    }
    if close {
        text.push_str("Connection: close\r\n");
    }
    text.push_str("\r\n");
    text
}

/// A response's body.
enum Body {
    Bytes(Vec<u8>),
    /// `count` octets of a file from `start`.
    File {
        file: File,
        start: u64,
        count: u64,
    },
}

impl Body {
    fn len(&self) -> u64 {
        match self {
            Body::Bytes(b) => b.len() as u64,
            Body::File { count, .. } => *count,
        }
    }
}

/// A final response to a request whose method is known.
struct Full {
    status: u16,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Body,
    close: bool,
}

impl Full {
    /// A status with its reason phrase as the body.
    fn status(status: u16, close: bool) -> Full {
        Full::from_response(Response::status(status), close)
    }

    fn from_response(response: Response, close: bool) -> Full {
        Full {
            status: response.status,
            content_type: response.content_type,
            headers: Vec::new(),
            body: Body::Bytes(response.body),
            close,
        }
    }

    fn header(mut self, name: &'static str, value: String) -> Full {
        self.headers.push((name, value));
        self
    }
}

/// Where response octets go: a connection's bounded writes, or the listener's one
/// non-blocking write to a refused connection.
trait Wire {
    /// The end of a response with `octets` body octets, fixed as it starts.
    fn end_for(&self, octets: u64) -> Deadline;
    /// Writes all of `bytes` by `end`, or fails.
    fn put(&mut self, bytes: &[u8], end: Deadline) -> io::Result<()>;
}

/// How a response went: the body octets sent, or why it failed. Whoever emits a response
/// must settle this; a failed one ends the connection with an `http-error`.
#[must_use = "a response's outcome decides the connection"]
struct Sent {
    status: u16,
    close: bool,
    result: io::Result<u64>,
}

/// Every response, by when it is sent. Only a final response to a request whose method is
/// known can carry a body; the others have no place for one.
enum Outgoing {
    /// A final response; to HEAD it keeps its headers and sends no body octets.
    Full { response: Full, head_only: bool },
    /// An interim response (`100 Continue`): its status line alone.
    Interim(u16),
    /// A response sent before any request is read (the busy 503): the method is unknown,
    /// so it has `Content-Length: 0` and no body for any method.
    Early(u16),
}

/// The one function that puts a response on the wire, for every status and route, the
/// `100 Continue` and the busy 503 included. A response to HEAD carries the headers it
/// would carry for GET, `Content-Length` included, and no body octets.
fn emit(wire: &mut dyn Wire, out: Outgoing) -> Sent {
    let (out, head_only) = match out {
        Outgoing::Full {
            response,
            head_only,
        } => (response, head_only),
        Outgoing::Interim(status) => {
            let end = wire.end_for(0);
            let line = format!("HTTP/1.1 {status} {}\r\n\r\n", reason(status));
            return Sent {
                status,
                close: false,
                result: wire.put(line.as_bytes(), end).map(|()| 0),
            };
        }
        Outgoing::Early(status) => {
            let end = wire.end_for(0);
            let head = head_text(status, "text/plain; charset=utf-8", 0, &[], true);
            return Sent {
                status,
                close: true,
                result: wire.put(head.as_bytes(), end).map(|()| 0),
            };
        }
    };
    let (status, close) = (out.status, out.close);
    let len = out.body.len();
    let octets = if head_only { 0 } else { len };
    let end = wire.end_for(octets);
    let head = head_text(status, out.content_type, len, &out.headers, close);
    let result = match out.body {
        _ if octets == 0 => wire.put(head.as_bytes(), end).map(|()| 0),
        Body::Bytes(body) => {
            let mut all = head.into_bytes();
            all.extend_from_slice(&body);
            wire.put(&all, end).map(|()| octets)
        }
        Body::File { file, start, count } => wire
            .put(head.as_bytes(), end)
            .and_then(|()| put_file(wire, &Instant::now, file, start, count, end)),
    };
    Sent {
        status,
        close,
        result,
    }
}

/// Sends exactly `count` octets of `file` from `start`, a piece at a time. A file that
/// ends early (truncated after its length was sent) fails the response, so the
/// connection closes rather than leaving the client short of the length it was told.
fn put_file(
    wire: &mut dyn Wire,
    clock: &dyn Fn() -> Instant,
    mut file: impl Read + Seek,
    start: u64,
    count: u64,
    end: Deadline,
) -> io::Result<u64> {
    bounded(clock, end, |_| file.seek(SeekFrom::Start(start)))?;
    let mut buf = vec![0u8; PIECE];
    let mut sent = 0u64;
    while sent < count {
        let want = usize::try_from(count - sent).unwrap_or(PIECE).min(PIECE);
        // A file read takes no timeout; one that returns after the end is dropped unsent.
        let n = bounded(clock, end, |_| {
            file.read(buf.get_mut(..want).unwrap_or_default())
        })?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("file ended after {sent} of {count} octets"),
            ));
        }
        wire.put(buf.get(..n).unwrap_or_default(), end)?;
        sent += n as u64;
    }
    Ok(sent)
}

/// A connection refused at the cap: one non-blocking write, so the listener never waits.
struct Refusal<'a>(&'a Link);

impl Wire for Refusal<'_> {
    fn end_for(&self, _octets: u64) -> Deadline {
        Deadline::after(Duration::ZERO, Duration::ZERO)
    }

    fn put(&mut self, bytes: &[u8], _end: Deadline) -> io::Result<()> {
        self.0.write_now(bytes)
    }
}

/// The connection's socket. Outside this module it is reachable only through a bounded
/// read, a bounded write, the listener's one write that never waits, and a write-side
/// shutdown, so no code that holds a connection can wait on it past an end. Both writes ask
/// admission first (SPEC Answer-only list): this module is the only code that writes to a
/// peer, which a test reads the source to hold.
mod link {
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{Admission, Deadline, Overrun, bounded};

    /// The error a write returns when admission refused the peer.
    #[derive(Debug)]
    struct Refused;

    impl core::fmt::Display for Refused {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("admission refused the peer")
        }
    }

    impl std::error::Error for Refused {}

    /// Whether `e` is a write admission refused.
    pub(super) fn refused(e: &io::Error) -> bool {
        e.get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Refused>)
    }

    fn refusal() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, Refused)
    }

    pub(super) struct Link {
        stream: TcpStream,
        peer: SocketAddr,
        admit: Arc<Admission>,
    }

    impl Link {
        /// An accepted socket in blocking mode (Windows hands the listener's non-blocking
        /// mode to accepted sockets), with its peer; every write asks `admit`.
        pub(super) fn accepted(
            stream: TcpStream,
            admit: Arc<Admission>,
        ) -> io::Result<(Link, SocketAddr)> {
            let peer = stream.peer_addr()?;
            stream.set_nonblocking(false)?;
            Ok((
                Link {
                    stream,
                    peer,
                    admit,
                },
                peer,
            ))
        }

        /// One write, waiting at most the lesser of `most` and the time left to `end`, the
        /// admission it asks first included; one that completes after the end is `Expired`,
        /// and one admission refuses writes nothing.
        pub(super) fn write(
            &mut self,
            bytes: &[u8],
            end: Deadline,
            most: Duration,
        ) -> Result<usize, Overrun> {
            let (stream, peer, admit) = (&mut self.stream, self.peer, &self.admit);
            bounded(&Instant::now, end, |left| {
                let now = Instant::now();
                if !admit(peer, now.checked_add(left.min(most)).unwrap_or(now)) {
                    return Err(refusal());
                }
                stream.set_write_timeout(Some(left.min(most)))?;
                match stream.write(bytes) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(0),
                    Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                    other => other,
                }
            })
        }

        /// One read, waiting at most the lesser of `most` and the time left to `end`; also
        /// the time left when it started, zero when the end had already passed.
        pub(super) fn read(
            &mut self,
            buf: &mut [u8],
            end: Deadline,
            most: Duration,
        ) -> (Result<usize, Overrun>, Duration) {
            let stream = &mut self.stream;
            let mut had = Duration::ZERO;
            let read = bounded(&Instant::now, end, |left| {
                had = left;
                stream.set_read_timeout(Some(left.min(most)))?;
                stream.read(buf)
            });
            (read, had)
        }

        /// One write that never waits, admission included: all of `bytes` at once, or an
        /// error.
        pub(super) fn write_now(&self, bytes: &[u8]) -> io::Result<()> {
            if !(self.admit)(self.peer, Instant::now()) {
                return Err(refusal());
            }
            self.stream.set_nonblocking(true)?;
            match (&self.stream).write(bytes)? {
                n if n == bytes.len() => Ok(()),
                _ => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "the refused client could not take the 503 at once",
                )),
            }
        }

        /// Ends the write side; a shutdown does not wait.
        pub(super) fn close_write(&self) {
            let _ = self.stream.shutdown(Shutdown::Write);
        }
    }
}

use link::Link;

/// The method token of a request line, when it has one, for answers to heads that do not
/// parse: a HEAD still gets no body.
fn method_token(raw: &[u8]) -> String {
    let token = raw
        .split(|b| matches!(b, b' ' | b'\r' | b'\n'))
        .next()
        .unwrap_or_default();
    core::str::from_utf8(token)
        .ok()
        .filter(|t| t.len() <= 16 && t.bytes().all(|b| b.is_ascii_uppercase()))
        .unwrap_or_default()
        .to_owned()
}

/// What a request leads to. Only the connection loop acts on it.
#[must_use = "the connection loop acts on every request's outcome"]
enum Next {
    /// A final response to emit.
    Answer {
        out: Full,
        method: String,
        path: String,
    },
    /// An interim response failed: the connection ends with an `http-error`.
    Failed { path: String, error: io::Error },
    /// Nothing to send (the peer went away): the connection ends.
    Close,
}

impl Next {
    fn answer(method: &str, path: &str, out: Full) -> Next {
        Next::Answer {
            out,
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    /// An error status that closes the connection.
    fn fail(method: &str, path: &str, status: u16) -> Next {
        Next::answer(method, path, Full::status(status, true))
    }
}

/// What a failed accept means for the listener.
enum AcceptError {
    /// Nothing to accept now, or the one connection went away before it was taken.
    Nothing,
    /// Out of descriptors or buffers: the connection waits and the listener tries again.
    Resources,
    /// The listener itself is broken.
    Fatal,
}

fn accept_error(e: &io::Error) -> AcceptError {
    #[cfg(windows)]
    const RESOURCES: [i32; 2] = [10024, 10055]; // WSAEMFILE, WSAENOBUFS
    #[cfg(not(windows))]
    const RESOURCES: [i32; 4] = [24, 23, 105, 12]; // EMFILE, ENFILE, ENOBUFS, ENOMEM
    match e.kind() {
        io::ErrorKind::WouldBlock
        | io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptError::Nothing,
        _ if e.raw_os_error().is_some_and(|c| RESOURCES.contains(&c)) => AcceptError::Resources,
        _ => AcceptError::Fatal,
    }
}

/// How a request's body is framed (RFC 9112 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
}

impl Framing {
    fn has_body(self) -> bool {
        !matches!(self, Framing::None | Framing::Length(0))
    }
}

/// The framing of a head: one `Content-Length` value or `chunked` alone, never both.
fn framing(head: &Head) -> Option<Framing> {
    let lengths: Vec<&str> = head
        .all("content-length")
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    let codings: Vec<&str> = head.all("transfer-encoding").collect();
    match (lengths.as_slice(), codings.as_slice()) {
        ([], []) => Some(Framing::None),
        ([], [coding]) if coding.trim().eq_ignore_ascii_case("chunked") => Some(Framing::Chunked),
        ([first, rest @ ..], []) if rest.iter().all(|v| v == first) => {
            if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            first.parse().ok().map(Framing::Length)
        }
        _ => None,
    }
}

/// Why a read ended early.
enum ReadEnd {
    /// Silent for longer than the operation allows between reads.
    Timeout,
    /// The operation passed its absolute end.
    Expired,
    /// The peer closed, or the socket failed.
    Closed,
    /// The octets break the framing.
    Malformed,
}

/// One accepted connection: its socket and the octets read but not yet used.
struct Connection {
    link: Link,
    peer: SocketAddr,
    shared: Arc<Shared>,
    pending: Vec<u8>,
}

/// The end of a head in `buf`: the length of the head and the octets it uses with its blank
/// line, which ends in CRLF or a bare LF.
fn head_end(buf: &[u8]) -> Option<(usize, usize)> {
    buf.iter().enumerate().find_map(|(i, b)| {
        if *b != b'\n' {
            return None;
        }
        match buf.get(i + 1..) {
            Some([b'\n', ..]) => Some((i + 1, i + 2)),
            Some([b'\r', b'\n', ..]) => Some((i + 1, i + 3)),
            _ => None,
        }
    })
}

/// The longest wait for a peer that keeps a connection open after the server is done.
const LINGER: Duration = Duration::from_secs(2);
/// The longest chunk-size or trailer line.
const MAX_LINE: usize = 4096;
/// How much of a body is read or written at once.
const PIECE: usize = 64 * 1024;
/// How long the listener waits for a connection before it looks at the stop flag again.
const POLL: Duration = Duration::from_millis(250);

/// The absolute end of one operation, fixed when it starts and never later than
/// `max_transfer` after it. Every octet read or written passes a check against it.
#[derive(Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    /// `bound` from now, at most `max`.
    fn after(bound: Duration, max: Duration) -> Deadline {
        let now = Instant::now();
        // An end past what the clock can hold is no end: it reads as already passed.
        Deadline(now.checked_add(bound.min(max)).unwrap_or(now))
    }

    /// The time left at `now`, or `None` once the end has passed.
    fn left(self, now: Instant) -> Option<Duration> {
        Some(self.0.saturating_duration_since(now)).filter(|d| !d.is_zero())
    }
}

/// Why a bounded call produced nothing.
#[derive(Debug)]
enum Overrun {
    /// The operation's end passed, before the call or while it ran; whatever the call
    /// produced is dropped.
    Expired,
    Failed(io::Error),
}

impl From<Overrun> for io::Error {
    fn from(o: Overrun) -> io::Error {
        match o {
            Overrun::Expired => {
                io::Error::new(io::ErrorKind::TimedOut, "operation passed its time bound")
            }
            Overrun::Failed(e) => e,
        }
    }
}

/// The one way a bounded operation blocks (SPEC, Waits): `call` gets the time left to
/// `end` for its own timeout, and the clock is read again when it returns, so a result
/// that arrives after the end (a file read or a socket read that crossed it) is dropped as
/// `Expired`. A write already handed to the kernel before the end counts as sent; the
/// operation still ends at the next call.
fn bounded<T>(
    clock: &dyn Fn() -> Instant,
    end: Deadline,
    call: impl FnOnce(Duration) -> io::Result<T>,
) -> Result<T, Overrun> {
    let left = end.left(clock()).ok_or(Overrun::Expired)?;
    let value = call(left).map_err(Overrun::Failed)?;
    end.left(clock()).ok_or(Overrun::Expired)?;
    Ok(value)
}

/// When the reads of one operation give up: its end, and the longest silence between two
/// reads.
#[derive(Clone, Copy)]
struct Bound {
    end: Deadline,
    silence: Duration,
}

impl Bound {
    fn until(end: Deadline) -> Bound {
        Bound {
            end,
            silence: Duration::MAX,
        }
    }
}

/// The time `octets` take at `rate` octets per second; `Duration::MAX` for a zero rate,
/// which validation refuses. No arithmetic here can overflow.
fn at_rate(octets: u64, rate: u64) -> Duration {
    if rate == 0 {
        return Duration::MAX;
    }
    let nanos = u128::from(octets % rate) * 1_000_000_000 / u128::from(rate);
    Duration::new(octets / rate, u32::try_from(nanos).unwrap_or(0))
}

/// The head in `buf` after any empty lines: where it starts, its length, and the octets it
/// uses with its blank line.
fn head_span(buf: &[u8]) -> Option<(usize, usize, usize)> {
    let mut start = 0;
    loop {
        match buf.get(start..) {
            Some([b'\n', ..]) => start += 1,
            Some([b'\r', b'\n', ..]) => start += 2,
            _ => break,
        }
    }
    let (len, used) = head_end(buf.get(start..)?)?;
    Some((start, len, start + used))
}

impl Wire for Connection {
    /// The write bound plus the body (and a head's worth) at the minimum rate, at most
    /// `max_transfer`.
    fn end_for(&self, octets: u64) -> Deadline {
        let config = self.shared.config;
        let octets = octets.saturating_add(MAX_HEAD as u64);
        Deadline::after(
            config
                .write_timeout
                .saturating_add(at_rate(octets, config.min_rate)),
            config.max_transfer,
        )
    }

    /// The one way octets go to the peer: each write waits at most the lesser of
    /// `write_timeout` and the time left, and the end is checked after every write as well
    /// as before, so a write that completes past the end still fails the response.
    fn put(&mut self, mut bytes: &[u8], end: Deadline) -> io::Result<()> {
        let most = self.shared.config.write_timeout;
        while !bytes.is_empty() {
            let written = self.link.write(bytes, end, most)?;
            bytes = bytes.get(written..).unwrap_or_default();
        }
        Ok(())
    }
}

impl Connection {
    fn new(link: Link, peer: SocketAddr, shared: Arc<Shared>) -> Connection {
        Connection {
            link,
            peer,
            shared,
            pending: Vec::new(),
        }
    }

    fn emit(&self, event: HttpEvent) {
        self.shared.events.emit(event);
    }

    /// Requests until the peer closes, a bound passes, or a response closes the connection.
    fn serve(mut self) {
        let mut first = true;
        loop {
            let head = match self.read_head(first) {
                Ok(Some(head)) => head,
                Err(HeadWait::Header) => {
                    return self.emit(HttpEvent::HeaderTimeout { peer: self.peer });
                }
                Err(HeadWait::Idle) => return self.emit(HttpEvent::IdleClosed { peer: self.peer }),
                Err(HeadWait::TooLarge) => {
                    let method = method_token(&self.pending);
                    let next = Next::fail(&method, "", 431);
                    self.act(next);
                    return self.linger();
                }
                Ok(None) | Err(HeadWait::Closed) => return,
            };
            first = false;
            let next = self.request(&head);
            if !self.act(next) {
                return self.linger();
            }
        }
    }

    /// Reads one head. The first request's head has `header_timeout` from the connection.
    /// Between requests the wait for the first octet is `idle_timeout`, and from that octet
    /// (an empty line counts) the head has `header_timeout`.
    fn read_head(&mut self, first: bool) -> Result<Option<Vec<u8>>, HeadWait> {
        let config = self.shared.config;
        if !first && self.pending.is_empty() {
            let idle = Deadline::after(config.idle_timeout, config.max_transfer);
            match self.ready(Bound::until(idle), |p| !p.is_empty()) {
                Ok(()) => {}
                Err(ReadEnd::Timeout | ReadEnd::Expired) => return Err(HeadWait::Idle),
                Err(_) => return Ok(None),
            }
        }
        let end = Deadline::after(config.header_timeout, config.max_transfer);
        match self.ready(Bound::until(end), |p| {
            head_span(p).is_some() || p.len() > MAX_HEAD
        }) {
            Ok(()) => {}
            Err(ReadEnd::Timeout | ReadEnd::Expired) => return Err(HeadWait::Header),
            Err(_) if self.pending.iter().all(|b| matches!(b, b'\r' | b'\n')) => {
                return Ok(None);
            }
            Err(_) => return Err(HeadWait::Closed),
        }
        let Some((start, len, used)) =
            head_span(&self.pending).filter(|(_, len, _)| *len <= MAX_HEAD)
        else {
            return Err(HeadWait::TooLarge);
        };
        let head = self
            .pending
            .get(start..start + len)
            .unwrap_or_default()
            .to_vec();
        self.pending.drain(..used.min(self.pending.len()));
        Ok(Some(head))
    }

    /// The one way octets are taken from the peer: returns once `enough` holds for what is
    /// buffered, reading more as needed, and only while the bound's end has not passed, so
    /// buffered octets are held to the end as much as fresh ones.
    fn ready(&mut self, bound: Bound, enough: impl Fn(&[u8]) -> bool) -> Result<(), ReadEnd> {
        loop {
            if bound.end.left(Instant::now()).is_none() {
                return Err(ReadEnd::Expired);
            }
            if enough(&self.pending) {
                return Ok(());
            }
            self.fill(bound)?;
        }
    }

    /// One read into `pending`, waiting at most the lesser of `left` and `silence`.
    fn fill(&mut self, bound: Bound) -> Result<(), ReadEnd> {
        let silence = bound.silence;
        let mut buf = [0u8; 8192];
        let (read, waited) = self.link.read(&mut buf, bound.end, silence);
        match read {
            Ok(0) => Err(ReadEnd::Closed),
            Ok(n) => {
                self.pending
                    .extend_from_slice(buf.get(..n).unwrap_or_default());
                Ok(())
            }
            Err(Overrun::Expired) => Err(ReadEnd::Expired),
            Err(Overrun::Failed(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                // Silence ended the wait only when it was shorter than the time left.
                if silence < waited {
                    Err(ReadEnd::Timeout)
                } else {
                    Err(ReadEnd::Expired)
                }
            }
            Err(Overrun::Failed(e)) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
            Err(Overrun::Failed(_)) => Err(ReadEnd::Closed),
        }
    }

    /// Up to `max` body octets, within the bound.
    fn take(&mut self, max: usize, bound: Bound) -> Result<Vec<u8>, ReadEnd> {
        self.ready(bound, |p| !p.is_empty())?;
        let n = max.min(self.pending.len());
        Ok(self.pending.drain(..n).collect())
    }

    /// One line of a chunked body, without its line end, within the bound.
    fn line(&mut self, bound: Bound) -> Result<Vec<u8>, ReadEnd> {
        self.ready(bound, |p| p.contains(&b'\n') || p.len() > MAX_LINE)?;
        let Some(i) = self.pending.iter().position(|b| *b == b'\n') else {
            return Err(ReadEnd::Malformed);
        };
        let mut line: Vec<u8> = self.pending.drain(..=i).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Ok(line)
    }

    /// The line end after a chunk's data.
    fn chunk_end(&mut self, bound: Bound) -> Result<(), ReadEnd> {
        let first = self.take(1, bound)?;
        let first = if first == b"\r" {
            self.take(1, bound)?
        } else {
            first
        };
        if first == b"\n" {
            Ok(())
        } else {
            Err(ReadEnd::Malformed)
        }
    }

    /// Feeds a body to `intake` as it arrives; the octets fed, or why it stopped.
    fn feed(
        &mut self,
        framing: Framing,
        bound: Bound,
        intake: &mut dyn Intake,
        fed: &mut u64,
    ) -> Result<(), BodyEnd> {
        let mut pass = |conn: &mut Connection, mut left: u64| -> Result<(), BodyEnd> {
            while left > 0 {
                let piece = conn.take(usize::try_from(left).unwrap_or(PIECE).min(PIECE), bound)?;
                // A call into the store is one blocking call on the body's bound: one that
                // returns after the end is dropped, and the body ends expired.
                bounded(&Instant::now, bound.end, |_| Ok(intake.chunk(&piece)))
                    .map_err(|_| BodyEnd::Read(ReadEnd::Expired))?
                    .map_err(BodyEnd::Refused)?;
                left -= piece.len() as u64;
                *fed += piece.len() as u64;
            }
            Ok(())
        };
        match framing {
            Framing::None => Ok(()),
            Framing::Length(n) => pass(self, n),
            Framing::Chunked => loop {
                let line = self.line(bound)?;
                let size = line.split(|b| *b == b';').next().unwrap_or_default();
                let size = core::str::from_utf8(size)
                    .map_err(|_| ReadEnd::Malformed)?
                    .trim();
                if size.is_empty() || size.len() > 16 {
                    return Err(ReadEnd::Malformed.into());
                }
                let size = u64::from_str_radix(size, 16).map_err(|_| ReadEnd::Malformed)?;
                if size == 0 {
                    let mut trailers = 0usize;
                    loop {
                        let t = self.line(bound)?;
                        if t.is_empty() {
                            return Ok(());
                        }
                        trailers += t.len();
                        if trailers > MAX_HEAD {
                            return Err(ReadEnd::Malformed.into());
                        }
                    }
                }
                pass(self, size)?;
                self.chunk_end(bound)?;
            },
        }
    }

    /// Acts on a request's outcome, the only place a final response is emitted and its
    /// outcome turned into an event; false when the connection must end.
    fn act(&mut self, next: Next) -> bool {
        match next {
            Next::Close => false,
            Next::Failed { path, error } => {
                self.write_failed(&path, &error);
                false
            }
            Next::Answer { out, method, path } => {
                let sent = emit(
                    self,
                    Outgoing::Full {
                        response: out,
                        head_only: method == "HEAD",
                    },
                );
                match sent.result {
                    Ok(bytes) => {
                        self.emit(HttpEvent::Served {
                            peer: self.peer,
                            method,
                            path,
                            status: sent.status,
                            bytes,
                        });
                        !sent.close
                    }
                    Err(error) => {
                        self.write_failed(&path, &error);
                        false
                    }
                }
            }
        }
    }

    fn write_failed(&self, path: &str, error: &io::Error) {
        if link::refused(error) {
            return self.emit(HttpEvent::Refused { peer: self.peer });
        }
        self.emit(HttpEvent::WriteFailed {
            peer: self.peer,
            path: path.to_owned(),
            message: error.to_string(),
        });
    }

    /// What one request leads to.
    fn request(&mut self, raw: &[u8]) -> Next {
        let head = match parse_head(raw) {
            Ok(h) => h,
            Err(HeadError::UnsupportedVersion) => return Next::fail(&method_token(raw), "", 505),
            Err(HeadError::Malformed(_)) => return Next::fail(&method_token(raw), "", 400),
        };
        let method = head.method.clone();
        let path_text = head.target.split('?').next().unwrap_or_default().to_owned();
        let keep = head.version == Version::Http11
            && !head
                .all("connection")
                .flat_map(|v| v.split(','))
                .any(|t| t.trim().eq_ignore_ascii_case("close"));
        let Ok((path, query)) = split_target(&head.target) else {
            return Next::fail(&method, &path_text, 400);
        };
        let Some(framing) = framing(&head) else {
            return Next::fail(&method, &path_text, 400);
        };
        // Where the request goes is decided once, the same way for every method: the path is
        // classified, then only a reporting path may carry a body, then the method is checked.
        let components = match normalize(&path) {
            Ok(c) => c,
            Err(e) => {
                return Next::fail(&method, &path_text, if e.is_refusal() { 403 } else { 404 });
            }
        };
        let class = classify(&components);
        if framing.has_body() && class.is_none() {
            return Next::fail(&method, &path_text, 400);
        }
        match method_check(&method, class) {
            RouteMatch::Fetch => self.get(&head, &path_text, &path, &query, keep),
            RouteMatch::Report(kind, subject) => {
                let report = Report {
                    kind,
                    subject,
                    query,
                    headers: head.headers.clone(),
                    peer: self.peer,
                };
                self.report(&head, &path_text, &report, framing, keep)
            }
            RouteMatch::WrongMethod { allow } => Next::answer(
                &method,
                &path_text,
                Full::status(405, true).header("Allow", allow.to_owned()),
            ),
        }
    }

    fn get(
        &mut self,
        head: &Head,
        path_text: &str,
        path: &[u8],
        query: &[(String, String)],
        keep: bool,
    ) -> Next {
        let method = head.method.as_str();
        let resource = match self.shared.site.open(path, query, self.peer.ip()) {
            Ok(r) => r,
            Err(e) => {
                let status = if e.is_refusal() { 403 } else { 404 };
                return Next::answer(method, path_text, Full::status(status, !keep));
            }
        };
        let (len, etag, modified, content_type) = match &resource {
            Resource::File(f) => {
                let nanos = f
                    .modified
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                (
                    f.len,
                    Some(format!("\"{:x}-{nanos:x}\"", f.len)),
                    Some(http_date(f.modified)),
                    "application/octet-stream",
                )
            }
            Resource::Document {
                bytes,
                content_type,
            } => (bytes.len() as u64, None, None, *content_type),
        };
        let answer = evaluate(
            head.header("range"),
            head.header("if-range"),
            len,
            etag.as_deref(),
            modified.as_deref(),
        );
        let mut headers = vec![("Accept-Ranges", "bytes".to_owned())];
        headers.extend(etag.map(|e| ("ETag", e)));
        headers.extend(modified.map(|m| ("Last-Modified", m)));
        let (status, start, count) = match answer {
            RangeAnswer::Full => (200, 0, len),
            RangeAnswer::Partial { start, end } => {
                headers.push(("Content-Range", format!("bytes {start}-{end}/{len}")));
                (206, start, end - start + 1)
            }
            RangeAnswer::Unsatisfiable => {
                headers.push(("Content-Range", format!("bytes */{len}")));
                let mut out = Full::status(416, !keep);
                out.headers = headers;
                return Next::answer(method, path_text, out);
            }
        };
        let body = match resource {
            Resource::File(f) => Body::File {
                file: f.file,
                start,
                count,
            },
            Resource::Document { bytes, .. } => {
                let from = usize::try_from(start).unwrap_or(usize::MAX);
                let to = usize::try_from(start + count).unwrap_or(usize::MAX);
                Body::Bytes(bytes.get(from..to).unwrap_or_default().to_vec())
            }
        };
        Next::answer(
            method,
            path_text,
            Full {
                status,
                content_type,
                headers,
                body,
                close: !keep,
            },
        )
    }

    fn report(
        &mut self,
        head: &Head,
        path_text: &str,
        report: &Report,
        framing: Framing,
        keep: bool,
    ) -> Next {
        let method = head.method.as_str();
        let kind = report.kind;
        let framed = match (kind.streamed(), framing) {
            (_, Framing::Length(n)) => kind
                .cap()
                .is_none_or(|cap| n <= cap)
                .then_some(())
                .ok_or(413),
            (true, Framing::Chunked) => Ok(()),
            _ => Err(411),
        };
        if let Err(status) = framed {
            return Next::fail(method, path_text, status);
        }
        // A stream is admitted only with its job's life; a capped body needs none.
        let config = self.shared.config;
        let max = config.max_transfer;
        let admitted = if kind.streamed() {
            self.shared.reports.open_stream(report).map(|s| {
                let bound = Bound {
                    end: Deadline::after(s.life, max),
                    silence: config.stream_idle_timeout,
                };
                (s.intake, bound)
            })
        } else {
            self.shared.reports.open(report).map(|intake| {
                let bound = match framing {
                    Framing::Length(n) => Bound {
                        end: Deadline::after(
                            config
                                .idle_timeout
                                .saturating_add(at_rate(n, config.min_rate)),
                            max,
                        ),
                        silence: config.idle_timeout,
                    },
                    Framing::None | Framing::Chunked => {
                        Bound::until(Deadline::after(config.idle_timeout, max))
                    }
                };
                (intake, bound)
            })
        };
        let (mut intake, bound) = match admitted {
            Ok(a) => a,
            Err(status) => return Next::fail(method, path_text, status),
        };
        if head
            .header("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            let sent = emit(self, Outgoing::Interim(100));
            if let Err(error) = sent.result {
                let _ = intake.finish(StreamEnd::Broken);
                return Next::Failed {
                    path: path_text.to_owned(),
                    error,
                };
            }
        }
        let mut fed = 0u64;
        let outcome = self.feed(framing, bound, intake.as_mut(), &mut fed);
        let (end, status, response) = conclude(intake, outcome, bound.end);
        if kind.streamed() {
            self.emit(HttpEvent::StreamEnded {
                peer: self.peer,
                kind,
                subject: report.subject.clone(),
                end,
                bytes: fed,
            });
        }
        match (response, status) {
            (Some(response), _) => {
                Next::answer(method, path_text, Full::from_response(response, !keep))
            }
            (None, Some(status)) => Next::fail(method, path_text, status),
            (None, None) => Next::Close,
        }
    }

    /// Closes after a final response: the write side first, then whatever the peer still
    /// sends is read and dropped, within a bound, so the response is not lost to a reset.
    fn linger(mut self) {
        self.link.close_write();
        let end = Deadline::after(self.shared.config.idle_timeout.min(LINGER), LINGER);
        let mut buf = [0u8; 8192];
        loop {
            let (read, _) = self.link.read(&mut buf, end, Duration::MAX);
            if matches!(read, Ok(0) | Err(_)) {
                return;
            }
        }
    }
}

/// Tells the store how a body ended and decides the answer: for a complete body, its
/// response, unless its finish returned after `end`; otherwise the decided status.
fn conclude(
    intake: Box<dyn Intake>,
    outcome: Result<(), BodyEnd>,
    end: Deadline,
) -> (StreamEnd, Option<u16>, Option<Response>) {
    match outcome {
        // The store's finish of a complete body is one blocking call on the body's
        // bound. One that returns after the end is dropped: the store has the report,
        // and the client is told it timed out (at-least-once; see `Intake::finish`).
        // If the end passed before the call, the store is still told: it gets `Expired`.
        Ok(()) => {
            let mut unfinished = Some(intake);
            let finished = bounded(&Instant::now, end, |_| {
                Ok(unfinished.take().map(|i| i.finish(StreamEnd::Complete)))
            });
            if let Some(intake) = unfinished {
                let _ = intake.finish(StreamEnd::Expired);
            }
            match finished {
                Ok(Some(response)) => (StreamEnd::Complete, None, Some(response)),
                Ok(None) | Err(_) => (StreamEnd::Expired, Some(408), None),
            }
        }
        Err(failed) => {
            let (end, status) = match failed {
                BodyEnd::Read(ReadEnd::Timeout) => (StreamEnd::Idle, Some(408)),
                BodyEnd::Read(ReadEnd::Expired) => (StreamEnd::Expired, Some(408)),
                BodyEnd::Read(ReadEnd::Malformed) => (StreamEnd::Broken, Some(400)),
                BodyEnd::Read(ReadEnd::Closed) => (StreamEnd::Broken, None),
                BodyEnd::Refused(status) => (StreamEnd::Broken, Some(status)),
            };
            // The outcome is decided; the store is told of it, and its answer unused.
            let _ = intake.finish(end);
            (end, status, None)
        }
    }
}

/// Why a head was not read.
enum HeadWait {
    /// The head did not complete within `header_timeout`.
    Header,
    /// No request within `idle_timeout` on a kept-alive connection.
    Idle,
    TooLarge,
    Closed,
}

/// Why a body stopped.
enum BodyEnd {
    Read(ReadEnd),
    /// The intake refused more, with this status.
    Refused(u16),
}

impl From<ReadEnd> for BodyEnd {
    fn from(end: ReadEnd) -> Self {
        BodyEnd::Read(end)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Cursor;

    /// A wire that keeps what it is given.
    struct Record(Vec<u8>);

    impl Wire for Record {
        fn end_for(&self, _octets: u64) -> Deadline {
            Deadline(Instant::now())
        }

        fn put(&mut self, bytes: &[u8], _end: Deadline) -> io::Result<()> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    /// A file whose second read returns after the clock has passed `late`.
    struct Slow<'a> {
        data: Cursor<Vec<u8>>,
        clock: &'a Cell<Instant>,
        late: Instant,
        reads: u32,
    }

    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.reads == 2 {
                self.clock.set(self.late);
            }
            self.data.read(buf)
        }
    }

    impl Seek for Slow<'_> {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.data.seek(to)
        }
    }

    #[test]
    fn a_file_read_that_crosses_the_end_is_not_sent() {
        let t0 = Instant::now();
        let clock = Cell::new(t0);
        let end = Deadline(t0 + Duration::from_secs(1));
        let file = Slow {
            data: Cursor::new(vec![7u8; PIECE * 3]),
            clock: &clock,
            late: t0 + Duration::from_secs(1),
            reads: 0,
        };
        let mut wire = Record(Vec::new());
        let sent = put_file(&mut wire, &|| clock.get(), file, 0, (PIECE * 3) as u64, end);
        assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            wire.0.len(),
            PIECE,
            "only the read that ended in time was sent"
        );
    }

    #[test]
    fn a_bounded_call_gets_the_time_left_and_its_late_result_is_dropped() {
        let t0 = Instant::now();
        let clock = Cell::new(t0);
        let end = Deadline(t0 + Duration::from_secs(3));
        let mut given = Duration::ZERO;
        let on_time = bounded(&|| clock.get(), end, |left| {
            given = left;
            Ok(1)
        });
        assert_eq!(on_time.unwrap(), 1);
        assert_eq!(given, Duration::from_secs(3));
        let late = bounded(&|| clock.get(), end, |_| {
            clock.set(t0 + Duration::from_secs(3));
            Ok(2)
        });
        assert!(matches!(late, Err(Overrun::Expired)));
        let never = bounded(&|| clock.get(), end, |_| -> io::Result<()> {
            panic!("called after the end")
        });
        assert!(matches!(never, Err(Overrun::Expired)));
    }
}
