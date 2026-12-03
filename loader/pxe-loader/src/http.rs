//! HTTP/1.1 over the firmware's TCP4 protocol (SPEC Server and loader protocol, Transport and
//! Loader bounds).
//!
//! The loader speaks HTTP itself rather than through `EFI_HTTP_PROTOCOL`, because OVMF's HTTP
//! driver waits inside its own calls (5 s for a response head, longer to connect), where no
//! deadline of the loader's can end the wait. Every TCP4 operation here completes through an
//! event, so each wait is the loader's: the exchange is a state machine (`Bounded`) that
//! `rt::drive` runs (SPEC Waits and bounds). Its transitions are given `now`; nothing here reads
//! the clock or waits.
//!
//! Each phase's end is fixed when it starts: connect and head 30 s; a request's send and a
//! response body's receive `http1::transfer_end` (30 s plus the length at 1 MiB/s, at most
//! 20 minutes), with each send or receive also bound to make progress within 60 s. A trickle
//! that keeps every receive alive still ends at the transfer's end. The caller's deadline,
//! when given, bounds all of it.
//!
//! Each exchange has its own TCP4 child and connection (`Connection: close`) and destroys it
//! when done, so no request ever runs on a connection a failed one left in an unknown state.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::mem::ManuallyDrop;
use core::ptr::{null, null_mut};

use pxe_loader::drive::{Flow, Machine, Stop};
use pxe_loader::http1::{self, Cause, FIRST_BYTE_MS, MAX_HEAD, Reached};
use pxe_loader::mem;
use pxe_wire::location::write_ipv4;

use crate::efi::{self, Handle, ServiceBinding, Tcp4, Tcp4CompletionToken, Tcp4Data, Tcp4IoToken};
use crate::net::{FetchError, Identity};
use crate::rt::{self, Gate, TokenEvent};
use crate::screen;
/// The most bytes one transmit or body receive covers.
const CHUNK: usize = 64 * 1024;
/// The most head bytes one receive takes.
const HEAD_CHUNK: usize = 1024;

/// Where a request goes and what it carries.
pub struct Target<'a> {
    pub method: &'static str,
    pub host: [u8; 4],
    pub port: u16,
    pub path: &'a str,
    /// The body and its content type.
    pub body: Option<(Vec<u8>, &'a str)>,
}

impl<'a> Target<'a> {
    pub fn get(host: [u8; 4], port: u16, path: &'a str) -> Target<'a> {
        Target {
            method: "GET",
            host,
            port,
            path,
            body: None,
        }
    }
}

pub struct Reply {
    pub body: Vec<u8>,
}

/// A failed exchange and how far it got, so transport choice can tell a server that could
/// not be reached from one that answered badly.
#[derive(Debug)]
pub struct Failed {
    pub error: FetchError,
    pub reached: Reached,
}

impl Failed {
    /// Only a connect whose completion status is on the allowlist, or whose 30 s phase ended
    /// (`http1::connect_completion`, `http1::transport_failed`).
    pub fn transport_failed(&self) -> bool {
        let cause = match self.error {
            FetchError::Connect(status) => http1::connect_completion(status),
            FetchError::ConnectTimeout => Cause::ConnectTimeout,
            FetchError::Timeout(CALLER) => Cause::CallerDeadline,
            FetchError::Firmware(..) if self.reached == Reached::NotConnected => Cause::Local,
            _ => Cause::Other,
        };
        http1::transport_failed(self.reached, cause)
    }

    pub fn text(&self) -> String {
        self.error.text()
    }
}

/// The timeout text for a caller's deadline.
const CALLER: &str = "the caller's deadline";

/// The token, packet and head buffer the firmware writes through; boxed so its address holds.
struct Io {
    done: TokenEvent,
    token: Tcp4IoToken,
    data: Tcp4Data,
    head: [u8; HEAD_CHUNK],
}

/// A TCP4 child, owned from the line after `CreateChild` made it. Dropped unsettled, it is
/// destroyed; a `DestroyChild` the firmware refuses is logged and the child is left, as
/// `Conn::release` leaves one it could not reset.
struct Child {
    sb: *mut ServiceBinding,
    handle: Handle,
    settled: bool,
}

impl Child {
    /// Destroys the child. True when the firmware did.
    fn destroy(&mut self) -> bool {
        self.settled = true;
        // SAFETY: DestroyChild on the binding that made this child.
        let s = unsafe { ((*self.sb).destroy_child)(self.sb, self.handle) };
        if efi::is_error(s) {
            screen::log(&format!(
                "TCP4 DestroyChild {}; the child is left",
                rt::status_text(s)
            ));
        }
        !efi::is_error(s)
    }

    /// Leaves the child to the firmware: it may still hold tokens.
    fn keep(&mut self) {
        self.settled = true;
        screen::log("TCP4 child not reset; it is left with its buffers");
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.settled {
            self.destroy();
        }
    }
}

/// One TCP4 child with one operation in flight at a time.
struct Conn {
    child: Child,
    tcp: *mut Tcp4,
    io: ManuallyDrop<Box<Io>>,
    /// `Some(true)` once the firmware has given everything back; `Some(false)` when it did not,
    /// and what it may still touch is leaked rather than freed.
    released: Option<bool>,
}

impl Conn {
    /// Creates the child, configures it and queues `Connect`: a firmware operation's start,
    /// admitted by `gate`.
    fn open(_admitted: Gate, id: &Identity, host: [u8; 4], port: u16) -> Result<Conn, FetchError> {
        let done =
            TokenEvent::new().ok_or(FetchError::Firmware("CreateEvent", efi::OUT_OF_RESOURCES))?;
        let sb_handle = id
            .tcp
            .ok_or(FetchError::Firmware("no TCP4 service", efi::UNSUPPORTED))?;
        let sb: *mut ServiceBinding = rt::handle_protocol(sb_handle, &efi::TCP4_SERVICE_BINDING)
            .ok_or(FetchError::Firmware("no TCP4 service", efi::UNSUPPORTED))?;
        let mut child: Handle = null_mut();
        // SAFETY: CreateChild on the NIC's TCP4 service binding.
        let s = unsafe { ((*sb).create_child)(sb, &raw mut child) };
        if efi::is_error(s) || child.is_null() {
            return Err(FetchError::Firmware("TCP4 CreateChild", s));
        }
        let child = Child {
            sb,
            handle: child,
            settled: false,
        };
        let Some(tcp) = rt::handle_protocol::<Tcp4>(child.handle, &efi::TCP4) else {
            // `child` is destroyed as it drops; nothing was issued on it.
            return Err(FetchError::Firmware("TCP4 on child", efi::UNSUPPORTED));
        };
        let mut c = Conn {
            child,
            tcp,
            io: ManuallyDrop::new(Box::new(Io {
                done,
                token: Tcp4IoToken {
                    completion: Tcp4CompletionToken {
                        event: null_mut(),
                        status: efi::SUCCESS,
                    },
                    packet: null_mut(),
                },
                data: Tcp4Data {
                    flag_a: false,
                    flag_b: false,
                    data_length: 0,
                    fragment_count: 1,
                    fragment: efi::Tcp4FragmentData {
                        fragment_length: 0,
                        fragment_buffer: null_mut(),
                    },
                },
                head: [0; HEAD_CHUNK],
            })),
            released: None,
        };
        let (station, mask, default) = match id.station {
            Some((ip, mask)) => (ip, mask, false),
            None => ([0; 4], [0; 4], true),
        };
        let config = efi::Tcp4Config {
            type_of_service: 0,
            time_to_live: 64,
            access_point: efi::Tcp4AccessPoint {
                use_default_address: default,
                station_address: station,
                subnet_mask: mask,
                station_port: 0,
                remote_address: host,
                remote_port: port,
                active_flag: true,
            },
            control_option: null(),
        };
        // SAFETY: Configure with config data that lives through the call.
        let s = unsafe { ((*c.tcp).configure)(c.tcp, &raw const config) };
        if efi::is_error(s) {
            return Err(FetchError::Firmware("TCP4 Configure", s));
        }
        c.reset_token();
        // SAFETY: the boxed token lives until it completes or `release` settles it. `Connect`
        // only queues the work (UEFI 2.10 section 28.1.8: nonblocking).
        let s = unsafe { ((*c.tcp).connect)(c.tcp, &raw mut c.io.token.completion) };
        if efi::is_error(s) {
            return Err(FetchError::Firmware("TCP4 Connect", s));
        }
        Ok(c)
    }

    fn reset_token(&mut self) {
        let io = &mut **self.io;
        io.token.completion.event = io.done.notify();
        io.token.completion.status = efi::SUCCESS;
        io.token.packet = &raw mut io.data;
    }

    /// Issues a transmit (`receive` false) or receive of `len` bytes at `buf`, which the
    /// caller keeps in place until the operation completes or the connection is released.
    fn issue(&mut self, receive: bool, buf: *mut u8, len: usize) -> Result<(), FetchError> {
        let len32 = u32::try_from(len.min(CHUNK)).unwrap_or(0);
        self.reset_token();
        let io = &mut **self.io;
        io.data.flag_a = !receive;
        io.data.flag_b = false;
        io.data.data_length = len32;
        io.data.fragment_count = 1;
        io.data.fragment.fragment_length = len32;
        io.data.fragment.fragment_buffer = buf.cast();
        // SAFETY: token, packet and buffer stay in place until completion or release. Both only
        // queue the work: `Transmit` is nonblocking (section 28.1.10), `Receive` always
        // asynchronous (section 28.1.10.1).
        let s = unsafe {
            if receive {
                ((*self.tcp).receive)(self.tcp, &raw mut io.token)
            } else {
                ((*self.tcp).transmit)(self.tcp, &raw mut io.token)
            }
        };
        if efi::is_error(s) {
            return Err(FetchError::Firmware(
                if receive {
                    "TCP4 Receive"
                } else {
                    "TCP4 Transmit"
                },
                s,
            ));
        }
        Ok(())
    }

    fn event(&self) -> efi::Event {
        self.io.done.waitable()
    }

    /// The completed operation: its status and the bytes it moved.
    fn completed(&self) -> (efi::Status, usize) {
        let n = usize::try_from(self.io.data.data_length).unwrap_or(0);
        (self.io.token.completion.status, n)
    }

    /// Settles every outstanding token and destroys the child. True when the firmware gave
    /// everything back. Runs once.
    fn release(&mut self) -> bool {
        if let Some(r) = self.released {
            return r;
        }
        // SAFETY: Cancel and Configure(NULL) settle every token this child holds (UEFI 2.10
        // section 28.1.4); the child is destroyed only after that succeeded.
        let reset = unsafe {
            ((*self.tcp).cancel)(self.tcp, null_mut());
            ((*self.tcp).configure)(self.tcp, null())
        };
        // An instance never configured has nothing to reset.
        let ok = if !efi::is_error(reset) || reset == efi::NOT_STARTED {
            self.child.destroy()
        } else {
            // Its tokens stay with the firmware and their event names `relay`: the loader
            // must not unload (SPEC Waits and bounds, unsettled exchanges).
            self.child.keep();
            rt::unsettle();
            false
        };
        self.released = Some(ok);
        ok
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.release() {
            // SAFETY: the firmware holds no pointer into `io` any more.
            unsafe { ManuallyDrop::drop(&mut self.io) };
        }
        // Otherwise `io` stays allocated: the firmware may still write through the token.
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Connect,
    SendHead,
    SendBody,
    Head,
    Body,
}

impl Phase {
    fn waiting_for(self) -> &'static str {
        match self {
            Phase::Connect => "connection",
            Phase::SendHead | Phase::SendBody => "request sent",
            Phase::Head => "response head",
            Phase::Body => "response body",
        }
    }
}

pub enum Step {
    Pending,
    Done(Reply),
}

/// One request and its response, advanced by `step` each time `event` fires.
pub struct Exchange {
    conn: Conn,
    phase: Phase,
    reached: Reached,
    /// Absolute bound on the current operation, on the loader's clock.
    until: u64,
    /// The end of the send or the body receive in progress, fixed when it started.
    transfer_end: u64,
    out_head: Vec<u8>,
    out_body: Vec<u8>,
    sent: usize,
    head: Vec<u8>,
    body: Vec<u8>,
    got: usize,
    cap: u64,
}

impl Exchange {
    /// Starts the exchange; its connect phase ends 30 s from the gate's reading.
    pub fn start(
        gate: Gate,
        id: &Identity,
        to: Target<'_>,
        cap: u64,
    ) -> Result<Exchange, FetchError> {
        let now = gate.now();
        let mut host = String::new();
        let _ = write_ipv4(&mut host, to.host);
        if to.port != 80 {
            let _ = write!(host, ":{}", to.port);
        }
        let (out_body, body_meta) = match to.body {
            Some((b, ctype)) => {
                let len = b.len();
                (b, Some((len, ctype)))
            }
            None => (Vec::new(), None),
        };
        let out_head = http1::request_head(to.method, &host, to.path, body_meta).into_bytes();
        let conn = Conn::open(gate, id, to.host, to.port)?;
        Ok(Exchange {
            conn,
            phase: Phase::Connect,
            reached: Reached::NotConnected,
            until: now.saturating_add(FIRST_BYTE_MS),
            transfer_end: u64::MAX,
            out_head,
            out_body,
            sent: 0,
            head: Vec::new(),
            body: Vec::new(),
            got: 0,
            cap,
        })
    }

    pub fn event(&self) -> efi::Event {
        self.conn.event()
    }

    /// When the current phase runs out.
    pub fn until(&self) -> u64 {
        self.until
    }

    pub fn waiting_for(&self) -> &'static str {
        self.phase.waiting_for()
    }

    fn send_next(&mut self, now: u64) -> Result<(), FetchError> {
        let (buf, phase) = if self.phase == Phase::SendBody || self.sent >= self.out_head.len() {
            let at = self.sent.saturating_sub(self.out_head.len());
            (
                self.out_body.get_mut(at..).unwrap_or_default(),
                Phase::SendBody,
            )
        } else {
            (
                self.out_head.get_mut(self.sent..).unwrap_or_default(),
                Phase::SendHead,
            )
        };
        let (ptr, len) = (buf.as_mut_ptr(), buf.len());
        self.phase = phase;
        self.until = http1::next_bound(now, self.transfer_end);
        self.conn.issue(false, ptr, len)
    }

    fn receive_head(&mut self) -> Result<(), FetchError> {
        let ptr = self.conn.io.head.as_mut_ptr();
        self.conn.issue(true, ptr, HEAD_CHUNK)
    }

    fn receive_body(&mut self, now: u64) -> Result<(), FetchError> {
        let rest = self.body.get_mut(self.got..).unwrap_or_default();
        let (ptr, len) = (rest.as_mut_ptr(), rest.len());
        self.until = http1::next_bound(now, self.transfer_end);
        self.conn.issue(true, ptr, len)
    }

    /// Head bytes arrived: more are needed, or the head is judged and the body begins.
    fn on_head(&mut self, n: usize, now: u64) -> Result<Step, FetchError> {
        if n == 0 {
            return Err(FetchError::Closed);
        }
        let chunk = self
            .conn
            .io
            .head
            .get(..n.min(HEAD_CHUNK))
            .unwrap_or_default();
        if self.head.try_reserve(chunk.len()).is_err() {
            return Err(FetchError::NoMemory(chunk.len() as u64));
        }
        self.head.extend_from_slice(chunk);
        let Some(head) = http1::parse_head(&self.head).map_err(FetchError::Response)? else {
            if self.head.len() > MAX_HEAD {
                return Err(FetchError::Response(http1::ParseError::HeadTooLong));
            }
            self.receive_head()?;
            return Ok(Step::Pending);
        };
        self.reached = Reached::Head;
        // The status is judged before anything is sized from the response: only a 2xx head
        // gives a length.
        let length = match head.body {
            http1::Body::Read(n) => n,
            http1::Body::Refused => return Err(FetchError::Status(head.status)),
        };
        let length64 = length as u64;
        if length64 > self.cap {
            return Err(FetchError::TooLarge(length64));
        }
        self.body = mem::image_buffer(length).map_err(|whole| {
            if whole {
                FetchError::NoMemory(length64)
            } else {
                FetchError::NoHeadroom(length64)
            }
        })?;
        let early = self.head.get(head.len..).unwrap_or_default();
        let take = early.len().min(length);
        if let (Some(dst), Some(src)) = (self.body.get_mut(..take), early.get(..take)) {
            dst.copy_from_slice(src);
        }
        self.got = take;
        self.head = Vec::new();
        self.phase = Phase::Body;
        self.reached = Reached::Body;
        self.transfer_end = http1::transfer_end(now, length64);
        if self.got == length {
            return Ok(Step::Done(Reply {
                body: core::mem::take(&mut self.body),
            }));
        }
        self.receive_body(now)?;
        Ok(Step::Pending)
    }

    /// After `event` fired, with `now` before the phase's saved end: the next operation is
    /// issued, or the exchange ends.
    pub fn step(&mut self, now: u64) -> Result<Step, FetchError> {
        let (status, n) = self.conn.completed();
        if efi::is_error(status) && self.phase == Phase::Connect {
            return Err(FetchError::Connect(status));
        }
        if efi::is_error(status) {
            return Err(FetchError::Firmware(
                match self.phase {
                    Phase::Connect => "TCP4 connect",
                    Phase::SendHead | Phase::SendBody => "TCP4 send",
                    Phase::Head | Phase::Body => "TCP4 receive",
                },
                status,
            ));
        }
        match self.phase {
            Phase::Connect => {
                self.reached = Reached::Connected;
                let total = self.out_head.len() + self.out_body.len();
                self.transfer_end = http1::transfer_end(now, total as u64);
                self.send_next(now)?;
            }
            Phase::SendHead | Phase::SendBody => {
                self.sent = self.sent.saturating_add(n);
                if n == 0 {
                    return Err(FetchError::Timeout("request sent"));
                }
                if self.sent < self.out_head.len() + self.out_body.len() {
                    self.send_next(now)?;
                } else {
                    self.reached = Reached::Sent;
                    self.phase = Phase::Head;
                    self.until = now.saturating_add(FIRST_BYTE_MS);
                    self.receive_head()?;
                }
            }
            Phase::Head => return self.on_head(n, now),
            Phase::Body => {
                if n == 0 {
                    return Err(FetchError::Closed);
                }
                self.got = self.got.saturating_add(n).min(self.body.len());
                if self.got == self.body.len() {
                    return Ok(Step::Done(Reply {
                        body: core::mem::take(&mut self.body),
                    }));
                }
                self.receive_body(now)?;
            }
        }
        Ok(Step::Pending)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if !self.conn.release() {
            // The firmware may still read or write these through a token it did not give back.
            core::mem::forget(core::mem::take(&mut self.out_head));
            core::mem::forget(core::mem::take(&mut self.out_body));
            core::mem::forget(core::mem::take(&mut self.body));
        }
    }
}

/// An exchange as the loop drives it, under the caller's deadline when given.
struct Bounded {
    ex: Exchange,
    caller: Option<u64>,
}

impl Bounded {
    fn limit(&self) -> u64 {
        self.caller.map_or(self.ex.until, |u| u.min(self.ex.until))
    }

    fn failed(&self, error: FetchError) -> Failed {
        Failed {
            error,
            reached: self.ex.reached,
        }
    }
}

impl Machine for Bounded {
    type Event = efi::Event;
    type Out = Result<Reply, Failed>;

    fn waiting(&self, list: &mut Vec<(efi::Event, u64)>) {
        list.push((self.ex.event(), self.limit()));
    }

    fn wake_at(&self) -> u64 {
        self.limit()
    }

    fn fired(&mut self, _: usize, now: u64) -> Flow<Self::Out> {
        match self.ex.step(now) {
            Ok(Step::Pending) => Flow::Continue,
            Ok(Step::Done(r)) => Flow::Done(Ok(r)),
            Err(e) => Flow::Done(Err(self.failed(e))),
        }
    }

    fn timed(&mut self, now: u64) -> Flow<Self::Out> {
        if now < self.limit() {
            return Flow::Continue;
        }
        let error = if self.caller.is_some_and(|u| u < self.ex.until) {
            FetchError::Timeout(CALLER)
        } else if self.ex.phase == Phase::Connect {
            FetchError::ConnectTimeout
        } else {
            FetchError::Timeout(self.ex.waiting_for())
        };
        Flow::Done(Err(self.failed(error)))
    }

    fn refused(&mut self, status: usize) -> Self::Out {
        Err(self.failed(FetchError::Firmware("WaitForEvent", status)))
    }
}

/// One exchange to its end: bounded by each phase's own end and by `until` (absolute), the end
/// of the operation that owns it, when given; run by `rt::drive`. The outer `Err` is the loader
/// stopping (a lost clock, or this or an earlier exchange left unsettled): no exchange starts
/// after it. A gate refused because `until` passed is `FetchError::Ended`.
pub fn exchange(
    id: &Identity,
    to: Target<'_>,
    cap: u64,
    until: Option<u64>,
) -> Result<Result<Reply, Failed>, Stop> {
    let failed = |error| Failed {
        error,
        reached: Reached::NotConnected,
    };
    let end = until.unwrap_or(u64::MAX);
    let Some(gate) = rt::gate(end)? else {
        return Ok(Err(failed(FetchError::Ended)));
    };
    let ex = match Exchange::start(gate, id, to, cap) {
        Ok(ex) => ex,
        Err(e) => {
            // A child that could not be settled even here stops the loader.
            rt::stopped().map_or(Ok(()), Err)?;
            return Ok(Err(failed(e)));
        }
    };
    let mut bounded = Bounded { ex, caller: until };
    let out = rt::drive(&mut bounded, end);
    // The exchange is released here; a child it could not settle stops the loader.
    drop(bounded);
    rt::stopped().map_or(Ok(()), Err)?;
    out
}
