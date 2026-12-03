//! The UDP server loop: a listener per interface hands each read request to its own thread
//! and socket (a new transfer ID), under a cap.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use served_root::{Resource, Site};

use crate::codec::{ErrorCode, Packet, Request, error, parse};
use crate::transfer::{Action, Config, ConfigError, Overrun, Source, Transfer};

use link::{Datagram, Fault, Link};

/// Transfer events for the client's timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TftpEvent {
    /// A read request was accepted.
    Started {
        peer: SocketAddr,
        path: String,
        size: u64,
        blksize: usize,
        windowsize: u16,
    },
    /// The final block was acknowledged (`tftp-done`).
    Done {
        peer: SocketAddr,
        path: String,
        bytes: u64,
    },
    /// The server ended the request or transfer with an error (`tftp-error`).
    Error {
        peer: SocketAddr,
        path: String,
        code: u16,
        message: String,
    },
    /// The client ended the transfer with an error packet, as EDK2 does after a size probe.
    ClientAbort {
        peer: SocketAddr,
        path: String,
        code: u16,
        message: String,
    },
    /// A request refused because the transfer cap was reached.
    Busy { peer: SocketAddr },
    /// The listener could not receive for want of resources; it tries again after its poll
    /// bound.
    RecvFailed { message: String },
    /// The listener failed for good and has stopped.
    ListenerFailed { message: String },
    /// No thread could be made for a request: the client gets an error, the slot is free
    /// again, and the listener waits its poll bound before it receives again.
    SpawnFailed { peer: SocketAddr, message: String },
    /// Admission refused the peer at a send in the transfer; the transfer ended without
    /// sending it (SPEC Answer-only list).
    Refused { peer: SocketAddr, path: String },
}

impl TftpEvent {
    /// The event kind as SPEC names it.
    pub fn kind(&self) -> &'static str {
        match self {
            TftpEvent::Started { .. } => "tftp-start",
            TftpEvent::Done { .. } => "tftp-done",
            TftpEvent::Error { .. } => "tftp-error",
            TftpEvent::ClientAbort { .. } => "tftp-abort",
            TftpEvent::Busy { .. } => "tftp-busy",
            TftpEvent::RecvFailed { .. } => "tftp-recv-failed",
            TftpEvent::ListenerFailed { .. } => "tftp-listener-failed",
            TftpEvent::SpawnFailed { .. } => "tftp-spawn-failed",
            TftpEvent::Refused { .. } => "tftp-refused",
        }
    }
}

/// Where events go. `emit` is called from connection and transfer threads in the middle of
/// bounded operations, where it cannot itself be bounded without recursion: it must not
/// block (queue the event and return).
pub trait EventSink: Send + Sync {
    fn emit(&self, event: TftpEvent);
}

/// Makes the socket of a new transfer: on the server, bound to the interface address, port 0
/// and the interface device. Called before the transfer's end is fixed, so it must not
/// block.
pub type TransferSocket = dyn Fn() -> io::Result<UdpSocket> + Send + Sync;

/// Starts a worker thread for `work`, or fails when the system cannot make one; the work
/// is dropped unrun on failure. The server's own is `std::thread::Builder::spawn`.
pub type Spawner = dyn Fn(Box<dyn FnOnce() + Send>) -> io::Result<()> + Send + Sync;

/// A thread from the standard library, failing rather than panicking when none can be made.
pub fn spawn_thread(work: Box<dyn FnOnce() + Send>) -> io::Result<()> {
    std::thread::Builder::new().spawn(work).map(drop)
}

/// How often the listener looks at the stop flag while no request arrives.
const POLL: Duration = Duration::from_millis(250);

/// A TFTP server on one listening socket.
/// Whether the server answers a peer now. Asked before a request is read and before every
/// datagram the listener or a transfer sends; a refused send is not made, and a refused
/// transfer ends. It is called on the listener and transfer threads, so it must not block
/// (SPEC Calls that no bound covers): it is given the instant it must answer by, and one
/// that cannot decide by then refuses. The server's own admits every peer.
pub type Admission = dyn Fn(SocketAddr, Instant) -> bool + Send + Sync;

/// Admits every peer.
pub fn admit_all(_peer: SocketAddr, _by: Instant) -> bool {
    true
}

/// How long the listener lets admission wait: it serves every client, so a miss in the
/// neighbour table may hold it only briefly.
const LISTENER_ADMISSION: Duration = Duration::from_millis(100);

fn listener_deadline() -> Instant {
    let now = Instant::now();
    now.checked_add(LISTENER_ADMISSION).unwrap_or(now)
}

pub struct Server {
    admit: Arc<Admission>,
    listener: UdpSocket,
    transfer_socket: Arc<TransferSocket>,
    site: Arc<Site>,
    config: Config,
    max_transfers: usize,
    active: Arc<AtomicUsize>,
    events: Arc<dyn EventSink>,
    spawn: Arc<Spawner>,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server")
            .field("listener", &self.listener)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Counts a running transfer for as long as it lives.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What a failed receive on the listener means.
enum RecvError {
    /// Nothing arrived, or a stale reset from an earlier send.
    Nothing,
    /// Out of buffers or memory: worth trying again later.
    Resources,
    Fatal,
}

fn recv_error(e: &io::Error) -> RecvError {
    #[cfg(windows)]
    const RESOURCES: [i32; 1] = [10055]; // WSAENOBUFS
    #[cfg(not(windows))]
    const RESOURCES: [i32; 2] = [105, 12]; // ENOBUFS, ENOMEM
    if waits(e) {
        RecvError::Nothing
    } else if e.raw_os_error().is_some_and(|c| RESOURCES.contains(&c)) {
        RecvError::Resources
    } else {
        RecvError::Fatal
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// A receive error that leaves the socket as it was: nothing arrived in time, a stale reset, or
/// EINTR, which a socket with a receive timeout returns after any stop of the process (SIGSTOP,
/// a cgroup freeze, a tracer attaching) even with no signal handler (signal(7)).
fn waits(e: &io::Error) -> bool {
    is_timeout(e) || is_stale_reset(e) || e.kind() == io::ErrorKind::Interrupted
}

/// Windows reports an ICMP port unreachable from an earlier send as a reset on the next
/// receive; it says nothing about this socket.
fn is_stale_reset(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionReset
}

impl Server {
    /// A server answering on `listener`, with transfer sockets from `transfer_socket`; a
    /// configuration outside its ranges, or a cap of no transfers, is refused.
    pub fn new(
        listener: UdpSocket,
        transfer_socket: Arc<TransferSocket>,
        site: Arc<Site>,
        config: Config,
        max_transfers: usize,
        events: Arc<dyn EventSink>,
    ) -> Result<Server, ConfigError> {
        config.validate()?;
        if max_transfers == 0 {
            return Err(ConfigError("max_transfers is zero".to_owned()));
        }
        Ok(Server {
            admit: Arc::new(admit_all),
            listener,
            transfer_socket,
            site,
            config,
            max_transfers,
            active: Arc::new(AtomicUsize::new(0)),
            events,
            spawn: Arc::new(spawn_thread),
        })
    }

    /// The same server, answering only peers `admit` lets through: a refused peer's request
    /// is dropped unread, with no error packet and no transfer.
    #[must_use]
    pub fn with_admission(mut self, admit: Arc<Admission>) -> Server {
        self.admit = admit;
        self
    }

    /// The same server, making its transfer threads with `spawn`.
    #[must_use]
    pub fn with_spawner(mut self, spawn: Arc<Spawner>) -> Server {
        self.spawn = spawn;
        self
    }

    /// Serves until `stop` is set; the listener wakes every 250 ms to look at it. The
    /// listener never blocks: it waits on readiness for at most its poll bound, and its own
    /// replies (errors and busy) are single non-blocking sends, dropped if they would wait.
    pub fn run(&self, stop: &AtomicBool) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let poll = Timespec::try_from(POLL).map_err(io::Error::other)?;
        let mut buf = vec![0u8; MAX_REQUEST];
        while !stop.load(Ordering::SeqCst) {
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&poll)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(self.listener_failed(e.into())),
            }
            match self.listener.recv_from(&mut buf) {
                Ok((n, peer)) => self.request(buf.get(..n).unwrap_or_default(), peer),
                Err(e) => match recv_error(&e) {
                    RecvError::Nothing => {}
                    RecvError::Resources => {
                        let message = e.to_string();
                        self.events.emit(TftpEvent::RecvFailed { message });
                        std::thread::sleep(POLL);
                    }
                    RecvError::Fatal => return Err(self.listener_failed(e)),
                },
            }
        }
        Ok(())
    }

    fn listener_failed(&self, e: io::Error) -> io::Error {
        let message = e.to_string();
        self.events.emit(TftpEvent::ListenerFailed { message });
        e
    }

    /// The listener's one send, made only to a peer admission lets through now.
    fn send_listener(&self, bytes: &[u8], peer: SocketAddr) {
        if (self.admit)(peer, listener_deadline()) {
            let _ = self.listener.send_to(bytes, peer);
        }
    }

    fn reply_error(&self, peer: SocketAddr, path: &str, code: ErrorCode, message: &str) {
        self.send_listener(&error(code, message), peer);
        self.events.emit(TftpEvent::Error {
            peer,
            path: path.to_owned(),
            code: code as u16,
            message: message.to_owned(),
        });
    }

    fn request(&self, bytes: &[u8], peer: SocketAddr) {
        if !(self.admit)(peer, listener_deadline()) {
            return;
        }
        let request = match parse(bytes) {
            Ok(Packet::Rrq(r)) => r,
            Ok(Packet::Wrq(r)) => {
                let path = String::from_utf8_lossy(&r.filename).into_owned();
                return self.reply_error(
                    peer,
                    &path,
                    ErrorCode::AccessViolation,
                    "read-only server",
                );
            }
            // Stray transfer packets on the listening port are not requests.
            Ok(_) => return,
            Err(e) => {
                return self.reply_error(peer, "", ErrorCode::IllegalOperation, &e.to_string());
            }
        };
        let path = String::from_utf8_lossy(&request.filename).into_owned();
        if request.mode != "octet" {
            return self.reply_error(
                peer,
                &path,
                ErrorCode::NotDefined,
                "only octet mode is served",
            );
        }
        if self.active.fetch_add(1, Ordering::SeqCst) >= self.max_transfers {
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.send_listener(&error(ErrorCode::NotDefined, "server busy"), peer);
            return self.events.emit(TftpEvent::Busy { peer });
        }
        let slot = Slot(self.active.clone());
        let socket = match (self.transfer_socket)() {
            Ok(s) => s,
            Err(e) => {
                return self.reply_error(
                    peer,
                    &path,
                    ErrorCode::NotDefined,
                    &format!("no transfer socket: {e}"),
                );
            }
        };
        let job = Job {
            link: Link::new(socket, self.config.retransmit, self.admit.clone()),
            peer,
            path,
            request,
            site: self.site.clone(),
            config: self.config,
            events: self.events.clone(),
        };
        let work = Box::new(move || {
            let _slot = slot;
            job.run();
        });
        // A thread that cannot be made drops the job with its socket and its slot; the
        // client is told, and the listener waits its bound, as for a failed receive.
        if let Err(e) = (self.spawn)(work) {
            let message = e.to_string();
            self.send_listener(&error(ErrorCode::NotDefined, "server busy"), peer);
            self.events.emit(TftpEvent::SpawnFailed { peer, message });
            std::thread::sleep(POLL);
        }
    }
}

/// The largest request read: an RRQ with its options fits a 1500-octet datagram, and EDK2
/// stays well under 512.
const MAX_REQUEST: usize = 2048;

/// One transfer on its own socket and thread.
struct Job<S> {
    link: Link<S>,
    peer: SocketAddr,
    path: String,
    request: Request,
    site: Arc<Site>,
    config: Config,
    events: Arc<dyn EventSink>,
}

/// A served file as a positioned source.
struct FileSource(File);

impl Source for FileSource {
    /// Seeks, then reads until `buf` is full or the file ends, checking the time left after
    /// each step so a slow disk stops the read early rather than at the transfer's check.
    fn read_at(&mut self, offset: u64, buf: &mut [u8], left: Duration) -> io::Result<usize> {
        let start = Instant::now();
        let passed = || {
            (start.elapsed() >= left)
                .then(|| io::Error::new(io::ErrorKind::TimedOut, "read passed its time bound"))
        };
        self.0.seek(SeekFrom::Start(offset))?;
        if let Some(e) = passed() {
            return Err(e);
        }
        let mut filled = 0;
        while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
            let n = self.0.read(rest)?;
            if let Some(e) = passed() {
                return Err(e);
            }
            match n {
                0 => break,
                n => filled += n,
            }
        }
        Ok(filled)
    }
}

impl<S: Datagram> Job<S> {
    /// Sends a datagram that reports a decided outcome (an error packet). Its deadline is
    /// one retransmit interval from now, stated as the end it is sent by; a lost one is not
    /// resent, and one admission refuses is not sent.
    fn send_outcome(&self, bytes: &[u8]) {
        let now = Instant::now();
        let end = now.checked_add(self.config.retransmit).unwrap_or(now);
        if let Err(Fault::Refused) = self.link.send(bytes, self.peer, end) {
            self.refused();
        }
    }

    /// Sends a transfer datagram by the transfer's end, not at all once it has passed; false
    /// when admission refused the peer, which ends the transfer.
    fn send_within(&self, bytes: &[u8], end: Instant) -> bool {
        // Handed to the kernel, it counts as sent even if the end passed meanwhile; the
        // transfer then fails at its next gate. One refused before the end, or one that did
        // not leave, is a lost datagram, which the transfer's own end or retransmit settles.
        match self.link.send(bytes, self.peer, end) {
            Ok(_) | Err(Fault::Overrun(Overrun::Expired | Overrun::Failed(_))) => true,
            Err(Fault::Refused) => {
                self.refused();
                false
            }
        }
    }

    fn refused(&self) {
        self.events.emit(TftpEvent::Refused {
            peer: self.peer,
            path: self.path.clone(),
        });
    }

    fn event_error(&self, code: u16, message: String) {
        self.events.emit(TftpEvent::Error {
            peer: self.peer,
            path: self.path.clone(),
            code,
            message,
        });
    }

    /// Hands out what the transfer has due, one datagram at a time, each taken from the
    /// transfer's gate with the clock read as it is sent; true once the transfer has ended.
    fn drain(&self, transfer: &mut Transfer, source: &mut dyn Source) -> bool {
        while let Some(action) = transfer.next(&Instant::now, source) {
            match action {
                Action::Send(bytes) => {
                    if !self.send_within(&bytes, transfer.end()) {
                        return true;
                    }
                }
                Action::SendError(bytes) => self.send_outcome(&bytes),
                Action::Finished { bytes } => {
                    self.events.emit(TftpEvent::Done {
                        peer: self.peer,
                        path: self.path.clone(),
                        bytes,
                    });
                    return true;
                }
                Action::Failed { code, message, .. } => {
                    self.event_error(code, message);
                    return true;
                }
                Action::Aborted { code, message } => {
                    self.events.emit(TftpEvent::ClientAbort {
                        peer: self.peer,
                        path: self.path.clone(),
                        code,
                        message,
                    });
                    return true;
                }
            }
        }
        false
    }

    fn run(self) {
        let resource = match self.site.open(&self.request.filename, &[], self.peer.ip()) {
            Ok(r) => r,
            Err(e) => {
                let code = if e.is_refusal() {
                    ErrorCode::AccessViolation
                } else {
                    ErrorCode::FileNotFound
                };
                self.send_outcome(&error(code, &e.to_string()));
                return self.event_error(code as u16, e.to_string());
            }
        };
        let (len, mut source): (u64, Box<dyn Source>) = match resource {
            Resource::File(f) => (f.len, Box::new(FileSource(f.file))),
            Resource::Document { bytes, .. } => (bytes.len() as u64, Box::new(bytes)),
        };
        let mut transfer = Transfer::start(&self.request, len, &self.config, Instant::now());
        self.events.emit(TftpEvent::Started {
            peer: self.peer,
            path: self.path.clone(),
            size: len,
            blksize: transfer.blksize(),
            windowsize: transfer.windowsize(),
        });
        if self.drain(&mut transfer, source.as_mut()) {
            return;
        }
        let mut buf = vec![0u8; MAX_REQUEST];
        while let Some(deadline) = transfer.deadline() {
            let now = Instant::now();
            let Some(wait) = deadline
                .checked_duration_since(now)
                .filter(|w| !w.is_zero())
            else {
                transfer.on_timeout(now);
                if self.drain(&mut transfer, source.as_mut()) {
                    return;
                }
                continue;
            };
            let received = self.link.recv(&mut buf, transfer.end(), wait);
            match received {
                Ok((n, from)) if from == self.peer => {
                    if let Ok(packet) = parse(buf.get(..n).unwrap_or_default()) {
                        transfer.on_packet(&packet, Instant::now());
                        if self.drain(&mut transfer, source.as_mut()) {
                            return;
                        }
                    }
                }
                // Another source's packets do not disturb the transfer (RFC 1350 section 4).
                // The reply is a send in the transfer, so it goes by the transfer's end, and
                // an end met while sending it fails the transfer as any expiry does.
                Ok((_, from)) => {
                    let reply = error(ErrorCode::UnknownTransferId, "unknown transfer ID");
                    // A source admission refuses gets nothing.
                    if let Err(Fault::Overrun(Overrun::Expired)) =
                        self.link.send(&reply, from, transfer.end())
                    {
                        transfer.on_timeout(Instant::now());
                        if self.drain(&mut transfer, source.as_mut()) {
                            return;
                        }
                    }
                }
                // A packet that arrived after the end is dropped; the transfer fails now.
                Err(Overrun::Expired) => {
                    transfer.on_timeout(Instant::now());
                    if self.drain(&mut transfer, source.as_mut()) {
                        return;
                    }
                }
                Err(Overrun::Failed(e)) if waits(&e) => {}
                Err(Overrun::Failed(e)) => return self.event_error(0, format!("socket: {e}")),
            }
        }
    }
}

/// The transfer socket. Outside this module it is reachable only through a send that takes
/// the end it must be sent by and a receive bounded the same way, so no datagram of a
/// transfer, its error packets and replies to other sources included, can wait past an end.
mod link {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};

    use std::sync::Arc;

    use crate::transfer::{Overrun, bounded};

    use super::Admission;

    /// Why a send was not made.
    pub(super) enum Fault {
        Overrun(Overrun),
        /// Admission refused the destination at this send.
        Refused,
    }

    /// What a transfer asks of its socket: a `UdpSocket` on the server, a scripted one in
    /// tests.
    pub(super) trait Datagram {
        fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()>;
        fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()>;
        fn send_to(&self, bytes: &[u8], to: SocketAddr) -> io::Result<usize>;
        fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    }

    impl Datagram for UdpSocket {
        fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            UdpSocket::set_write_timeout(self, t)
        }
        fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            UdpSocket::set_read_timeout(self, t)
        }
        fn send_to(&self, bytes: &[u8], to: SocketAddr) -> io::Result<usize> {
            UdpSocket::send_to(self, bytes, to)
        }
        fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            UdpSocket::recv_from(self, buf)
        }
    }

    pub(super) struct Link<S> {
        socket: S,
        /// The longest one datagram may wait: one retransmit interval.
        most: Duration,
        /// Asked before every send.
        admit: Arc<Admission>,
    }

    impl<S: Datagram> Link<S> {
        pub(super) fn new(socket: S, most: Duration, admit: Arc<Admission>) -> Link<S> {
            Link {
                socket,
                most,
                admit,
            }
        }

        /// The only send: nothing to a destination admission refuses now; otherwise waits at
        /// most the lesser of one retransmit interval and the time left to `end`, sends
        /// nothing once `end` has passed, and is `Expired` when it returns after it.
        pub(super) fn send(
            &self,
            bytes: &[u8],
            to: SocketAddr,
            end: Instant,
        ) -> Result<usize, Fault> {
            // Admission is a bounded call like the send: it answers by the lesser of one
            // retransmit interval and the transfer's end, refusing what it cannot settle.
            let now = Instant::now();
            let by = now.checked_add(self.most).map_or(end, |b| b.min(end));
            if !(self.admit)(to, by) {
                return Err(Fault::Refused);
            }
            bounded(&Instant::now, end, |left| {
                self.socket.set_write_timeout(Some(left.min(self.most)))?;
                self.socket.send_to(bytes, to)
            })
            .map_err(Fault::Overrun)
        }

        /// One receive, waiting at most the lesser of `wait` and the time left to `end`.
        pub(super) fn recv(
            &self,
            buf: &mut [u8],
            end: Instant,
            wait: Duration,
        ) -> Result<(usize, SocketAddr), Overrun> {
            bounded(&Instant::now, end, |left| {
                self.socket.set_read_timeout(Some(left.min(wait)))?;
                self.socket.recv_from(buf)
            })
        }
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
    use std::sync::Mutex;

    /// Each send's destination and the write timeout it was given.
    type Sends = Arc<Mutex<Vec<(SocketAddr, Option<Duration>)>>>;

    /// A transfer socket whose first receive is a packet from another source after
    /// `first_wait`, and whose sends to that source block for their whole write timeout,
    /// as a full send buffer would.
    struct Scripted {
        stranger: SocketAddr,
        first_wait: Duration,
        delivered: AtomicBool,
        write_timeout: Mutex<Option<Duration>>,
        read_timeout: Mutex<Option<Duration>>,
        sends: Sends,
    }

    impl Datagram for Scripted {
        fn set_write_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            *self.write_timeout.lock().unwrap() = t;
            Ok(())
        }
        fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
            *self.read_timeout.lock().unwrap() = t;
            Ok(())
        }
        fn send_to(&self, bytes: &[u8], to: SocketAddr) -> io::Result<usize> {
            let timeout = *self.write_timeout.lock().unwrap();
            self.sends.lock().unwrap().push((to, timeout));
            if to == self.stranger {
                std::thread::sleep(timeout.unwrap());
            }
            Ok(bytes.len())
        }
        fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            if !self.delivered.swap(true, Ordering::SeqCst) {
                std::thread::sleep(self.first_wait);
                buf[..4].copy_from_slice(&[0, 4, 0, 1]);
                return Ok((4, self.stranger));
            }
            std::thread::sleep(self.read_timeout.lock().unwrap().unwrap());
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    struct Collect(Mutex<Vec<TftpEvent>>);

    impl EventSink for Collect {
        fn emit(&self, event: TftpEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    /// A tracer attaching to the server under its unit interrupted receives with EINTR; a
    /// transfer waits through it like a timeout, and so does the listener.
    #[test]
    fn an_interrupted_receive_is_waited_through() {
        let interrupted = io::Error::from(io::ErrorKind::Interrupted);
        assert!(waits(&interrupted));
        assert!(matches!(recv_error(&interrupted), RecvError::Nothing));
        assert!(!waits(&io::Error::from(io::ErrorKind::PermissionDenied)));
    }

    #[test]
    fn a_reply_to_another_source_waits_no_longer_than_the_transfer_has_left() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"payload").unwrap();
        let site = Site::new(Arc::new(served_root::NoContent))
            .mount(
                "",
                served_root::ServedRoot::with_options(
                    dir.path(),
                    served_root::RootOptions {
                        allow_unconfined_dev_host: true,
                    },
                )
                .unwrap(),
            )
            .unwrap();
        // The transfer has 300 ms; the stranger's packet comes at 200 ms, when about 100 ms
        // are left and a retransmit interval (the old write timeout) is 2 s.
        let config = Config {
            retransmit: Duration::from_secs(2),
            max_transfer: Duration::from_millis(300),
            ..Config::default()
        };
        let stranger: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let socket = Scripted {
            stranger,
            first_wait: Duration::from_millis(200),
            delivered: AtomicBool::new(false),
            write_timeout: Mutex::new(None),
            read_timeout: Mutex::new(None),
            sends: Arc::new(Mutex::new(Vec::new())),
        };
        let sends = socket.sends.clone();
        let events = Arc::new(Collect(Mutex::new(Vec::new())));
        let job = Job {
            link: Link::new(socket, config.retransmit, Arc::new(admit_all)),
            peer: "127.0.0.1:7".parse().unwrap(),
            path: "f".to_owned(),
            request: Request {
                filename: b"f".to_vec(),
                mode: "octet".to_owned(),
                options: Vec::new(),
            },
            site: Arc::new(site),
            config,
            events: events.clone(),
        };
        let started = Instant::now();
        job.run();
        let sends = sends.lock().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        let to_stranger: Vec<_> = sends.iter().filter(|(to, _)| *to == stranger).collect();
        assert_eq!(to_stranger.len(), 1);
        let timeout = to_stranger[0].1.unwrap();
        assert!(
            timeout <= Duration::from_millis(150),
            "waited up to {timeout:?}"
        );
        let events = events.0.lock().unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, TftpEvent::Error { message, .. } if message.contains("time bound"))
            ),
            "{events:?}"
        );
    }

    /// A transfer whose peer is refused between two blocks sends nothing more and ends with
    /// `Refused` (SPEC Answer-only list: admission at every send).
    #[test]
    fn a_peer_refused_mid_transfer_gets_no_further_datagram() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), vec![7u8; 4096]).unwrap();
        let site = Site::new(Arc::new(served_root::NoContent))
            .mount(
                "",
                served_root::ServedRoot::with_options(
                    dir.path(),
                    served_root::RootOptions {
                        allow_unconfined_dev_host: true,
                    },
                )
                .unwrap(),
            )
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let allowed = Arc::new(AtomicBool::new(true));
        let flag = allowed.clone();
        let admit: Arc<Admission> = Arc::new(move |_, _| flag.load(Ordering::SeqCst));
        let events = Arc::new(Collect(Mutex::new(Vec::new())));
        let config = Config {
            retransmit: Duration::from_millis(200),
            ..Config::default()
        };
        let job = Job {
            link: Link::new(server, config.retransmit, admit),
            peer: client.local_addr().unwrap(),
            path: "f".to_owned(),
            request: Request {
                filename: b"f".to_vec(),
                mode: "octet".to_owned(),
                options: Vec::new(),
            },
            site: Arc::new(site),
            config,
            events: events.clone(),
        };
        let thread = std::thread::spawn(move || job.run());
        let mut buf = [0u8; 1024];
        let (n, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..4], &[0, 3, 0, 1], "block 1 first, {n} octets");
        allowed.store(false, Ordering::SeqCst);
        client.send_to(&[0, 4, 0, 1], from).unwrap();
        thread.join().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(
            client.recv_from(&mut buf).is_err(),
            "nothing after the refusal"
        );
        let events = events.0.lock().unwrap();
        assert!(
            matches!(events.last(), Some(TftpEvent::Refused { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn a_file_source_stops_once_its_time_left_has_passed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, vec![7u8; 4096]).unwrap();
        let mut source = FileSource(File::open(&path).unwrap());
        let mut buf = vec![0u8; 512];
        let late = source.read_at(0, &mut buf, Duration::ZERO);
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let on_time = source.read_at(512, &mut buf, Duration::from_secs(60));
        assert_eq!(on_time.unwrap(), 512);
    }
}
