//! One read transfer as a sans-IO state machine: packets and the current time in, packets to
//! send and the outcome out. The caller owns the socket and the clock.

use std::io;
use std::time::{Duration, Instant};

use crate::codec::{ErrorCode, Packet, Request, encode, error};

/// Server limits for transfers (SPEC `[tftp]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Largest `blksize` granted; 1468 fits a 1500-octet MTU.
    pub max_blksize: u16,
    /// Largest `windowsize` granted.
    pub max_windowsize: u16,
    /// Retransmit interval when the client sends no `timeout` option.
    pub retransmit: Duration,
    /// Retransmits of one window before the transfer fails.
    pub retries: u32,
    /// The slowest whole transfer allowed, in octets per second: a transfer ends at its
    /// retransmit budget plus its size at this rate, however its ACKs are paced.
    pub min_rate: u64,
    /// The longest any one transfer may last, whatever its size or its client's `timeout`.
    pub max_transfer: Duration,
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

impl Config {
    /// Checks every value against its range (SPEC `[tftp]`); nothing is clamped.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let out = |name: &str, value: &dyn core::fmt::Debug, range: &str| {
            Err(ConfigError(format!("{name} {value:?} is outside {range}")))
        };
        if !(8..=65464).contains(&self.max_blksize) {
            return out("max_blksize", &self.max_blksize, "8 to 65464");
        }
        if self.max_windowsize == 0 {
            return out("max_windowsize", &self.max_windowsize, "1 to 65535");
        }
        if !(Duration::from_millis(1)..=Duration::from_secs(255)).contains(&self.retransmit) {
            return out("retransmit", &self.retransmit, "1 ms to 255 s");
        }
        if self.retries > 100 {
            return out("retries", &self.retries, "0 to 100");
        }
        if !(1024..=1024 * 1024 * 1024).contains(&self.min_rate) {
            return out("min_rate", &self.min_rate, "1 KiB/s to 1 GiB/s");
        }
        if !(Duration::from_millis(1)..=Duration::from_hours(24)).contains(&self.max_transfer) {
            return out("max_transfer", &self.max_transfer, "1 ms to 24 h");
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_blksize: 1468,
            max_windowsize: 16,
            retransmit: Duration::from_millis(1000),
            retries: 5,
            min_rate: 16 * 1024,
            max_transfer: Duration::from_hours(1),
        }
    }
}

/// Positioned reads of the file being sent.
///
/// A call is one blocking call on the transfer's bound (SPEC, Waits): the transfer measures
/// it and drops a result that returns after the end. Its internal steps are the
/// implementor's, who should stop early once `left` has passed.
pub trait Source {
    /// Fills `buf` from `offset`, short only at the end of the file; `left` is the time left
    /// to the transfer's end.
    fn read_at(&mut self, offset: u64, buf: &mut [u8], left: Duration) -> io::Result<usize>;
}

impl Source for Vec<u8> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8], _left: Duration) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let src = self.get(start..).unwrap_or_default();
        let n = src.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok(n)
    }
}

/// What the caller does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send these bytes to the client.
    Send(Vec<u8>),
    /// The client acknowledged the final block.
    Finished { bytes: u64 },
    /// The transfer failed; an error packet to the client is already in a `Send` before it
    /// when `told_client`.
    Failed {
        code: u16,
        message: String,
        told_client: bool,
    },
    /// The client ended the transfer with an error packet; nothing is sent back.
    Aborted { code: u16, message: String },
    /// Send this error packet. It reports a decided outcome, so it goes out even past the
    /// transfer's end, within one retransmit interval.
    SendError(Vec<u8>),
}

/// Why a bounded call produced nothing.
#[derive(Debug)]
pub enum Overrun {
    /// The end passed, before the call or while it ran; whatever it produced is dropped.
    Expired,
    Failed(io::Error),
}

/// The one way a bounded operation blocks (SPEC, Waits): `call` gets the time left to
/// `end` for its own timeout, and the clock is read again when it returns, so a result
/// that arrives after the end (a source read that crossed it) is dropped as `Expired`. A
/// datagram handed to the kernel before the end counts as sent.
pub fn bounded<T>(
    clock: &dyn Fn() -> Instant,
    end: Instant,
    call: impl FnOnce(Duration) -> io::Result<T>,
) -> Result<T, Overrun> {
    let left = Some(end.saturating_duration_since(clock()))
        .filter(|d| !d.is_zero())
        .ok_or(Overrun::Expired)?;
    let value = call(left).map_err(Overrun::Failed)?;
    if clock() >= end {
        return Err(Overrun::Expired);
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The OACK is out; data starts at ACK 0.
    AwaitOackAck,
    Sending,
    Ended,
}

/// What the transfer has yet to hand out through `next`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pending {
    Nothing,
    /// The OACK, once.
    Oack,
    /// The current window, from this block to its end, one block per `next`.
    Window(u64),
    /// An error packet to the client, then `Failed`.
    Error(ErrorCode, String),
    /// `Failed` after its error packet went out.
    Failed(u16, String),
    Finished,
    Aborted(u16, String),
}

/// One read transfer. Events (`on_packet`, `on_timeout`) only change its state; every
/// datagram and outcome leaves through `next`, one at a time, each checked against the
/// transfer's end at the moment it is handed out.
#[derive(Debug)]
pub struct Transfer {
    len: u64,
    blksize: usize,
    windowsize: u16,
    interval: Duration,
    retries: u32,
    retries_left: u32,
    phase: Phase,
    pending: Pending,
    oack: Vec<u8>,
    /// Absolute index (from 1) of the first unacknowledged block.
    next: u64,
    /// Absolute index of the final block, the first one shorter than `blksize`.
    last: u64,
    /// The next retransmit.
    deadline: Option<Instant>,
    /// The end of the whole transfer, set at its start.
    until: Instant,
}

/// The options granted for a request, in request order (RFC 2347, 2348, 2349, 7440).
fn negotiate(
    request: &Request,
    len: u64,
    config: &Config,
) -> (usize, u16, Duration, Vec<(String, String)>) {
    let mut blksize = 512usize;
    let mut windowsize = 1u16;
    let mut interval = config.retransmit;
    let mut granted: Vec<(String, String)> = Vec::new();
    // A repeated option counts once, the first: each name is recorded before its value is
    // judged, so a refused first value is not replaced by a later one.
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in &request.options {
        if seen.contains(&name.as_str()) {
            continue;
        }
        seen.push(name);
        let answer = match name.as_str() {
            "blksize" => value
                .parse::<u16>()
                .ok()
                .filter(|v| (8..=65464).contains(v))
                .map(|v| {
                    let v = v.min(config.max_blksize);
                    blksize = usize::from(v);
                    v.to_string()
                }),
            // On a read, only tsize=0 asks for the size (RFC 2349); other values are not a probe.
            "tsize" => (value.parse::<u64>() == Ok(0)).then(|| len.to_string()),
            "timeout" => value.parse::<u8>().ok().filter(|v| *v >= 1).map(|v| {
                interval = Duration::from_secs(u64::from(v));
                v.to_string()
            }),
            "windowsize" => value.parse::<u16>().ok().filter(|v| *v >= 1).map(|v| {
                let v = v.min(config.max_windowsize);
                windowsize = v;
                v.to_string()
            }),
            _ => None,
        };
        if let Some(answer) = answer {
            granted.push((name.clone(), answer));
        }
    }
    (blksize, windowsize, interval, granted)
}

impl Transfer {
    /// Starts a transfer of `len` octets for `request`: an OACK is due when it carries
    /// recognized options, else the first window of data. Its end is fixed here: the
    /// retransmit budget plus its size at `min_rate`, at most `max_transfer`.
    pub fn start(request: &Request, len: u64, config: &Config, now: Instant) -> Transfer {
        let (blksize, windowsize, interval, granted) = negotiate(request, len, config);
        let budget = interval
            .saturating_mul(config.retries.saturating_add(1))
            .saturating_add(at_rate(len, config.min_rate))
            .min(config.max_transfer);
        // An end past what the clock can hold is no end: it reads as already passed.
        let until = now.checked_add(budget).unwrap_or(now);
        let (phase, pending, oack) = if granted.is_empty() {
            (Phase::Sending, Pending::Window(1), Vec::new())
        } else {
            (
                Phase::AwaitOackAck,
                Pending::Oack,
                encode(&Packet::Oack(granted)),
            )
        };
        Transfer {
            len,
            blksize,
            windowsize,
            interval,
            retries: config.retries,
            retries_left: config.retries,
            phase,
            pending,
            oack,
            next: 1,
            last: len / blksize as u64 + 1,
            deadline: None,
            until,
        }
    }

    /// The one gate out of the transfer: the next datagram to send or outcome to report,
    /// `None` when nothing is due. A datagram is handed out only while `now` is before the
    /// transfer's end; past it the transfer fails instead, even partway through a window.
    /// `clock` is read before and after every blocking call; it must not block.
    pub fn next(&mut self, clock: &dyn Fn() -> Instant, source: &mut dyn Source) -> Option<Action> {
        let now = clock();
        let due_packet = matches!(self.pending, Pending::Oack | Pending::Window(_));
        if due_packet && now >= self.until {
            self.fail(ErrorCode::NotDefined, "transfer passed its time bound");
        }
        match std::mem::replace(&mut self.pending, Pending::Nothing) {
            Pending::Nothing => None,
            Pending::Oack => {
                self.deadline = Some(self.retransmit_at(now));
                Some(Action::Send(self.oack.clone()))
            }
            Pending::Window(n) => Some(self.block(n, clock, source)),
            Pending::Error(code, message) => {
                self.pending = Pending::Failed(code as u16, message.clone());
                Some(Action::SendError(error(code, &message)))
            }
            Pending::Failed(code, message) => Some(Action::Failed {
                code,
                message,
                told_client: true,
            }),
            Pending::Finished => Some(Action::Finished { bytes: self.len }),
            Pending::Aborted(code, message) => Some(Action::Aborted { code, message }),
        }
    }

    /// Handles a packet from the client's transfer ID.
    pub fn on_packet(&mut self, packet: &Packet, now: Instant) {
        if self.phase == Phase::Ended {
            return;
        }
        if now >= self.until {
            return self.fail(ErrorCode::NotDefined, "transfer passed its time bound");
        }
        match (self.phase, packet) {
            // Any error from the client ends the transfer without a reply (RFC 2347).
            (_, Packet::Error { code, message }) => {
                self.close();
                self.pending = Pending::Aborted(*code, message.clone());
            }
            (Phase::AwaitOackAck, Packet::Ack(0)) => {
                self.phase = Phase::Sending;
                self.retries_left = self.retries;
                self.pending = Pending::Window(self.next);
            }
            (Phase::Sending, Packet::Ack(block)) => match self.acked(*block) {
                Some(n) if n == self.last => {
                    self.close();
                    self.pending = Pending::Finished;
                }
                Some(n) => {
                    self.next = n + 1;
                    self.retries_left = self.retries;
                    self.pending = Pending::Window(self.next);
                }
                // A duplicate ACK never triggers a resend (RFC 1123 4.2.3.1).
                None => {}
            },
            _ => {}
        }
    }

    /// Handles the deadline passing: resend the window, or fail after the retries.
    pub fn on_timeout(&mut self, now: Instant) {
        if self.phase == Phase::Ended {
            return;
        }
        if now >= self.until {
            return self.fail(ErrorCode::NotDefined, "transfer passed its time bound");
        }
        if self.deadline.is_none_or(|d| now < d) {
            return;
        }
        if self.retries_left == 0 {
            return self.fail(
                ErrorCode::NotDefined,
                "timed out waiting for an acknowledgement",
            );
        }
        self.retries_left -= 1;
        self.pending = match self.phase {
            Phase::AwaitOackAck => Pending::Oack,
            Phase::Sending => Pending::Window(self.next),
            Phase::Ended => Pending::Nothing,
        };
    }

    /// When `on_timeout` is due: the next retransmit or the transfer's end, whichever is
    /// first; `None` once the transfer has ended.
    pub fn deadline(&self) -> Option<Instant> {
        if self.phase == Phase::Ended {
            return None;
        }
        self.deadline.map(|d| d.min(self.until))
    }

    /// The transfer's end, fixed at its start.
    pub fn end(&self) -> Instant {
        self.until
    }

    /// The negotiated block size.
    pub fn blksize(&self) -> usize {
        self.blksize
    }

    /// The negotiated window size.
    pub fn windowsize(&self) -> u16 {
        self.windowsize
    }

    fn window_end(&self) -> u64 {
        (self.next + u64::from(self.windowsize) - 1).min(self.last)
    }

    /// The absolute block an ACK names, if it is in the current window. Wire numbers wrap
    /// past 65535, and a window is at most 65535 blocks, so the match is unique.
    fn acked(&self, block: u16) -> Option<u64> {
        let ahead = (u64::from(block) + 65536 - self.next % 65536) % 65536;
        let n = self.next + ahead;
        (n <= self.window_end()).then_some(n)
    }

    /// Block `n` of the current window, read as it is handed out.
    fn block(&mut self, n: u64, clock: &dyn Fn() -> Instant, source: &mut dyn Source) -> Action {
        let offset = (n - 1) * self.blksize as u64;
        let want = usize::try_from(self.len.saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(self.blksize);
        let mut data = vec![0u8; want];
        // The length was advertised (tsize, and the block count follows from it): a file
        // that has shrunk since fails the transfer rather than ending it early.
        // A source read takes no timeout; one that returns after the end is dropped unsent.
        let failure = match bounded(clock, self.until, |left| {
            source.read_at(offset, &mut data, left)
        }) {
            Ok(got) if got == want => None,
            Ok(got) => Some(format!(
                "file ended at {} of {} octets",
                offset.saturating_add(got as u64),
                self.len
            )),
            Err(Overrun::Expired) => Some("transfer passed its time bound".to_owned()),
            Err(Overrun::Failed(e)) => Some(format!("read error: {e}")),
        };
        if let Some(message) = failure {
            self.fail(ErrorCode::NotDefined, &message);
            return self.next(clock, &mut Vec::new()).unwrap_or(Action::Failed {
                code: ErrorCode::NotDefined as u16,
                message,
                told_client: false,
            });
        }
        let now = clock();
        if n < self.window_end() {
            self.pending = Pending::Window(n + 1);
        } else {
            self.deadline = Some(self.retransmit_at(now));
        }
        let block = u16::try_from(n % 65536).unwrap_or_default();
        Action::Send(encode(&Packet::Data { block, data }))
    }

    /// The next retransmit after `now`, never past the transfer's end.
    fn retransmit_at(&self, now: Instant) -> Instant {
        now.checked_add(self.interval)
            .map_or(self.until, |at| at.min(self.until))
    }

    /// Ends the transfer with an error packet to the client, then `Failed`.
    fn fail(&mut self, code: ErrorCode, message: &str) {
        self.close();
        self.pending = Pending::Error(code, message.to_owned());
    }

    fn close(&mut self) {
        self.phase = Phase::Ended;
        self.deadline = None;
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
