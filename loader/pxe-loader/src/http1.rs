//! The little HTTP/1.1 the menu's long-poll speaks over its own TCP connection: one request
//! line out, and one bounded response in.

use alloc::string::String;
use core::fmt::Write;

/// The most response head the long-poll reads.
pub const MAX_HEAD: usize = 4096;

/// To connect, and from the request sent to the response head.
pub const FIRST_BYTE_MS: u64 = 30_000;
/// The longest any one send or receive may go without progress.
pub const PROGRESS_MS: u64 = 60_000;
/// A transfer's fixed allowance on top of its length at the minimum rate.
pub const TRANSFER_ALLOWANCE_MS: u64 = 30_000;
/// The slowest average rate a transfer may have: 1 MiB/s, taken as 1024 bytes per ms.
pub const MIN_BYTES_PER_MS: u64 = 1024;
/// The most time any one transfer gets: 20 minutes (1 GiB at the minimum rate fits).
pub const TRANSFER_MAX_MS: u64 = 1_200_000;

/// The absolute end of a request body's send or a response body's receive of `len` bytes,
/// fixed when it starts at `start`: the allowance plus the length at the minimum rate, capped.
pub fn transfer_end(start: u64, len: u64) -> u64 {
    let ms = TRANSFER_ALLOWANCE_MS.saturating_add(len.div_ceil(MIN_BYTES_PER_MS));
    start.saturating_add(ms.min(TRANSFER_MAX_MS))
}

/// The bound on the next send or receive of a transfer that ends at `end`: it must make
/// progress within `PROGRESS_MS`, and nothing it does moves `end`.
pub fn next_bound(now: u64, end: u64) -> u64 {
    end.min(now.saturating_add(PROGRESS_MS))
}

/// How far an exchange got before it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reached {
    NotConnected,
    Connected,
    Sent,
    Head,
    Body,
}

/// What ended an exchange, as transport choice sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The connect token completed with a status on the allowlist (`connect_completion`):
    /// refused, unreachable, or the connection establishment timer expired.
    Unreachable,
    /// The 30 s connect phase ended with no connection.
    ConnectTimeout,
    /// The loader's own firmware work failed before any connect result (an event, the TCP4
    /// child, its protocol, `Configure`, `Connect` refusing to start), or the connect token
    /// completed with a status off the allowlist: a fact about this machine, not the server.
    Local,
    /// The caller's deadline passed.
    CallerDeadline,
    /// Anything after a connection: a closed connection, a bad response, memory.
    Other,
}

/// EFI status codes (without the error bit) that mean the server cannot be reached over TCP.
/// `TIMEOUT` (18) and `ICMP_ERROR` (22) are UEFI 2.10 Appendix D; `CONNECTION_REFUSED` (106)
/// and `CONNECTION_RESET` (105) are section 28.1.10's `EFIERR(106)` and `EFIERR(105)`. The spec names the four unreachable statuses in section
/// 28.1.8 without values; 100 to 103 are EDK II's (`MdePkg` `UefiBaseType.h`).
pub mod code {
    pub const TIMEOUT: usize = 18;
    pub const ICMP_ERROR: usize = 22;
    pub const NETWORK_UNREACHABLE: usize = 100;
    pub const HOST_UNREACHABLE: usize = 101;
    pub const PROTOCOL_UNREACHABLE: usize = 102;
    pub const PORT_UNREACHABLE: usize = 103;
    pub const CONNECTION_RESET: usize = 105;
    pub const CONNECTION_REFUSED: usize = 106;
}

/// What a TCP4 `Connect` token's completion `status` means for transport choice (SPEC Events):
/// the allowlist of UEFI 2.10 section 28.1.8 statuses that establish the server is
/// unreachable over TCP is `Unreachable`; every other status is `Local`. A reset on a connect
/// token is the server's reset answering the SYN, a refusal: OVMF completes `Connect` with
/// `EFI_CONNECTION_RESET`, not `EFI_CONNECTION_REFUSED`, when the port is closed (measured in
/// the `tftp` scenario).
pub fn connect_completion(status: usize) -> Cause {
    let error = 1usize << (usize::BITS - 1);
    if status & error == 0 {
        return Cause::Local;
    }
    match status & !error {
        code::CONNECTION_REFUSED
        | code::CONNECTION_RESET
        | code::NETWORK_UNREACHABLE
        | code::HOST_UNREACHABLE
        | code::PROTOCOL_UNREACHABLE
        | code::PORT_UNREACHABLE
        | code::TIMEOUT
        | code::ICMP_ERROR => Cause::Unreachable,
        _ => Cause::Local,
    }
}

/// Whether a failed exchange shows the server cannot be reached over HTTP at all: only the
/// connect's own result, on the allowlist or the 30 s connect phase ending. A local failure before a connect
/// result is logged and the transport stays; anything after a connection was made is a fact
/// about that response, never about the transport.
pub fn transport_failed(reached: Reached, cause: Cause) -> bool {
    reached == Reached::NotConnected && matches!(cause, Cause::Unreachable | Cause::ConnectTimeout)
}

/// A request head that closes its connection after the answer: `Content-Length` and
/// `Content-Type` when a body follows.
pub fn request_head(method: &str, host: &str, path: &str, body: Option<(usize, &str)>) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    );
    if let Some((len, ctype)) = body {
        let _ = write!(s, "Content-Type: {ctype}\r\nContent-Length: {len}\r\n");
    }
    s.push_str("\r\n");
    s
}

/// A response head: its status code, what is done with its body, and the head's own length in
/// bytes with the blank line.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Head {
    pub status: u16,
    pub body: Body,
    pub len: usize,
}

/// The status's disposition of the body. Only a 2xx head gives a length, so nothing outside 2xx
/// can be sized, capped or read.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Body {
    /// A 2xx status: the body's `Content-Length`.
    Read(usize),
    /// Any other status: the body is never read.
    Refused,
}

/// The response head at the start of `buf`, once all of it has arrived. A head over
/// `MAX_HEAD`, its blank line included, is refused without waiting for the rest.
pub fn parse_head(buf: &[u8]) -> Result<Option<Head>, ParseError> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        // A head that fits would already be whole within the first `MAX_HEAD` bytes.
        return if buf.len() >= MAX_HEAD {
            Err(ParseError::HeadTooLong)
        } else {
            Ok(None)
        };
    };
    let len = end.saturating_add(4);
    if len > MAX_HEAD {
        return Err(ParseError::HeadTooLong);
    }
    let head = buf.get(..end).ok_or(ParseError::BadStatusLine)?;
    // Every line is split on CRLF; a CR or LF left inside a line is a control byte below, so
    // a bare CR or LF refuses the head.
    let mut lines = split_crlf(head);
    let status = lines
        .next()
        .and_then(status_line)
        .ok_or(ParseError::BadStatusLine)?;
    // Framing is settled here, once, before anything is sized from the response: every line a
    // valid field line, one length, stated once or repeated identically, no transfer coding
    // (the server never chunks to the loader), and no 2xx response without a length.
    let mut length: Option<usize> = None;
    for line in lines {
        let (k, v) = field_line(line).ok_or(ParseError::BadFieldLine)?;
        if k.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(ParseError::TransferEncoding);
        }
        if k.eq_ignore_ascii_case(b"content-length") {
            if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return Err(ParseError::BadLength);
            }
            let n = core::str::from_utf8(v)
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or(ParseError::BadLength)?;
            if length.is_some_and(|l| l != n) {
                return Err(ParseError::ConflictingLength);
            }
            length = Some(n);
        }
    }
    let body = match (length, (200..=299).contains(&status)) {
        (Some(n), true) => Body::Read(n),
        (None, true) => return Err(ParseError::NoLength),
        (_, false) => Body::Refused,
    };
    Ok(Some(Head { status, body, len }))
}

/// The lines of a head, split on CRLF.
fn split_crlf(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(head);
    core::iter::from_fn(move || {
        let r = rest?;
        if let Some(at) = r.windows(2).position(|w| w == b"\r\n") {
            rest = r.get(at + 2..);
            r.get(..at)
        } else {
            rest = None;
            Some(r)
        }
    })
}

/// `tchar` (RFC 9110 section 5.6.2): the bytes of a token, such as a field name.
fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A byte allowed in a field value or a reason phrase: visible ASCII, space, tab, or
/// `obs-text` (0x80 to 0xFF). Every other control byte, NUL, CR and LF included, is not.
fn text_byte(b: u8) -> bool {
    b == b' ' || b == b'\t' || (0x21..=0x7e).contains(&b) || b >= 0x80
}

/// `status-line` (RFC 9112 section 4): `HTTP/1.` and a digit, a space, three digits, and
/// either nothing or a space and a reason phrase.
fn status_line(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let (&minor, rest) = rest.split_first()?;
    let rest = rest.strip_prefix(b" ")?;
    let code = rest.get(..3)?;
    let reason = rest.get(3..)?;
    if !minor.is_ascii_digit() || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if let Some(r) = reason.strip_prefix(b" ") {
        r.iter().all(|&b| text_byte(b)).then_some(())?;
    } else if !reason.is_empty() {
        return None;
    }
    core::str::from_utf8(code).ok()?.parse().ok()
}

/// `field-line` (RFC 9112 section 5): a token name, a colon with no whitespace before it, and a
/// value of text bytes, its leading and trailing spaces and tabs removed. `None` for anything
/// else: no colon, an empty name, a line starting with a space or tab (`obs-fold`), whitespace
/// before the colon, or a control byte.
fn field_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (name, value) = (line.get(..colon)?, line.get(colon + 1..)?);
    if name.is_empty() || !name.iter().all(|&b| tchar(b)) {
        return None;
    }
    if !value.iter().all(|&b| text_byte(b)) {
        return None;
    }
    let ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = value.iter().position(|b| !ows(b)).unwrap_or(value.len());
    let end = value.iter().rposition(|b| !ows(b)).map_or(start, |e| e + 1);
    Some((name, value.get(start..end)?))
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ParseError {
    HeadTooLong,
    BadStatusLine,
    NoLength,
    BadFieldLine,
    BadLength,
    ConflictingLength,
    TransferEncoding,
}

impl ParseError {
    pub fn as_str(self) -> &'static str {
        match self {
            ParseError::HeadTooLong => "response head over 4 KiB",
            ParseError::BadStatusLine => "bad status line",
            ParseError::NoLength => "no Content-Length",
            ParseError::BadFieldLine => "a header line is not a valid field line",
            ParseError::BadLength => "Content-Length is not a number",
            ParseError::ConflictingLength => "Content-Length given twice with different values",
            ParseError::TransferEncoding => "Transfer-Encoding is not accepted",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_closes_its_connection() {
        assert_eq!(
            request_head("GET", "10.0.2.2", "/v1/boot/x/poll?wait=5", None),
            "GET /v1/boot/x/poll?wait=5 HTTP/1.1\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            request_head("POST", "h:8080", "/e", Some((3, "text/plain"))),
            "POST /e HTTP/1.1\r\nHost: h:8080\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\n"
        );
    }

    /// The status is known from the head alone, and only a 2xx head gives a length: a 404
    /// promising more than any cap, with its body arriving, still gives only its status.
    #[test]
    fn only_a_2xx_head_gives_a_length() {
        let mut h = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1000000000\r\n\r\n".to_vec();
        let len = h.len();
        h.extend(core::iter::repeat_n(b'x', 70_000));
        assert_eq!(
            parse_head(&h),
            Ok(Some(Head {
                status: 404,
                body: Body::Refused,
                len
            }))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 500 x\r\n\r\n").map(|h| h.map(|h| h.body)),
            Ok(Some(Body::Refused))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 302 x\r\nContent-Length: 3\r\n\r\nabc")
                .map(|h| h.map(|h| h.body)),
            Ok(Some(Body::Refused))
        );
        assert_eq!(parse_head(b"HTTP/1.1 200 OK\r\n"), Ok(None));
    }

    #[test]
    fn head_arrives_in_pieces() {
        let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nX: y\r\n\r\nscreenshot";
        let len = whole.len() - 10;
        for cut in 0..len {
            assert_eq!(parse_head(&whole[..cut]), Ok(None), "{cut}");
        }
        for cut in len..=whole.len() {
            assert_eq!(
                parse_head(&whole[..cut]),
                Ok(Some(Head {
                    status: 200,
                    body: Body::Read(10),
                    len
                }))
            );
        }
        assert_eq!(
            parse_head(b"HTTP/1.0 204 No\r\ncontent-length: 0\r\n\r\n").map(|h| h.map(|h| h.body)),
            Ok(Some(Body::Read(0)))
        );
    }

    /// `MAX_HEAD` bounds the whole head, its blank line included.
    #[test]
    fn the_head_cap_counts_the_whole_head() {
        let head = |n: usize| {
            let mut h = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ".to_vec();
            h.resize(n - 4, b'a');
            h.extend_from_slice(b"\r\n\r\n");
            assert_eq!(h.len(), n);
            h
        };
        assert_eq!(
            parse_head(&head(MAX_HEAD)).map(|h| h.map(|h| h.len)),
            Ok(Some(MAX_HEAD))
        );
        for n in [MAX_HEAD + 1, MAX_HEAD + 2, MAX_HEAD + 3, MAX_HEAD + 4] {
            assert_eq!(parse_head(&head(n)), Err(ParseError::HeadTooLong), "{n}");
        }
        // Without its blank line yet: the first `MAX_HEAD` bytes would hold a head that fits.
        let h = head(MAX_HEAD + 1);
        assert_eq!(parse_head(&h[..MAX_HEAD - 1]), Ok(None));
        assert_eq!(parse_head(&h[..MAX_HEAD]), Err(ParseError::HeadTooLong));
    }

    #[test]
    fn bounds_and_refusals() {
        let mut long = alloc::vec![b'a'; MAX_HEAD + 1];
        assert_eq!(parse_head(&long), Err(ParseError::HeadTooLong));
        long.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_head(&long), Err(ParseError::HeadTooLong));
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\n\r\n"),
            Err(ParseError::NoLength)
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"),
            Err(ParseError::BadLength)
        );
        for bad in [
            &b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert_eq!(parse_head(bad), Err(ParseError::BadStatusLine));
        }
    }

    #[test]
    fn a_transfer_ends_at_a_fixed_point() {
        assert_eq!(transfer_end(1000, 0), 1000 + TRANSFER_ALLOWANCE_MS);
        // 1 GiB at 1 MiB/s fits under the cap.
        let gib = 1u64 << 30;
        assert_eq!(transfer_end(0, gib), TRANSFER_ALLOWANCE_MS + gib / 1024);
        assert!(transfer_end(0, gib) < TRANSFER_MAX_MS);
        assert_eq!(transfer_end(7, 4 * gib), 7 + TRANSFER_MAX_MS);
        assert_eq!(transfer_end(u64::MAX - 5, gib), u64::MAX);
    }

    /// A server that sends one byte just inside each progress bound still ends at the
    /// transfer's end.
    #[test]
    fn a_trickle_still_ends_at_the_transfer_end() {
        let end = transfer_end(0, 256 << 20);
        let mut now = 0;
        let mut receives = 0u64;
        loop {
            let bound = next_bound(now, end);
            assert!(bound <= end);
            // One byte arrives 59 s after the last, inside each progress bound.
            let arrival = now + 59_000;
            if arrival >= bound {
                now = bound;
                break;
            }
            now = arrival;
            receives += 1;
            assert!(receives < 1000, "the trickle never ended");
        }
        assert_eq!(now, end);
    }

    #[test]
    fn only_a_failed_connect_changes_the_transport() {
        use Cause::*;
        use Reached::*;
        assert!(transport_failed(NotConnected, Unreachable));
        assert!(transport_failed(NotConnected, ConnectTimeout));
        // CreateEvent, CreateChild, protocol lookup or Configure failing is this machine's.
        assert!(!transport_failed(NotConnected, Local));
        assert!(!transport_failed(NotConnected, CallerDeadline));
        assert!(!transport_failed(NotConnected, Other));
        for reached in [Connected, Sent, Head, Body] {
            for cause in [Unreachable, ConnectTimeout, Local, CallerDeadline, Other] {
                assert!(!transport_failed(reached, cause), "{reached:?} {cause:?}");
            }
        }
    }

    /// Every status constant the loader defines (`efi.rs`) has its classification here: a new
    /// constant fails this test until it is classified.
    #[test]
    fn every_status_the_loader_defines_is_classified() {
        const UNREACHABLE: [&str; 8] = [
            "CONNECTION_REFUSED",
            "CONNECTION_RESET",
            "NETWORK_UNREACHABLE",
            "HOST_UNREACHABLE",
            "PROTOCOL_UNREACHABLE",
            "PORT_UNREACHABLE",
            "TIMEOUT",
            "ICMP_ERROR",
        ];
        const LOCAL: [&str; 17] = [
            "SUCCESS",
            "LOAD_ERROR",
            "INVALID_PARAMETER",
            "UNSUPPORTED",
            "BUFFER_TOO_SMALL",
            "NOT_READY",
            "DEVICE_ERROR",
            "OUT_OF_RESOURCES",
            "NO_MEDIA",
            "NOT_FOUND",
            "ACCESS_DENIED",
            "NO_MAPPING",
            "NOT_STARTED",
            "ABORTED",
            "SECURITY_VIOLATION",
            "HTTP_ERROR",
            "CONNECTION_FIN",
        ];
        let error = 1usize << (usize::BITS - 1);
        let mut seen = std::vec::Vec::new();
        for line in include_str!("efi.rs").lines() {
            let Some(rest) = line.strip_prefix("pub const ") else {
                continue;
            };
            let Some((name, value)) = rest.split_once(": Status = ") else {
                continue;
            };
            let value = value.trim_end_matches(';');
            let status = match value.strip_prefix("ERR | 0x") {
                Some(hex) => error | usize::from_str_radix(hex, 16).unwrap(),
                None => value.parse::<usize>().unwrap(),
            };
            let want = if UNREACHABLE.contains(&name) {
                Cause::Unreachable
            } else if LOCAL.contains(&name) {
                Cause::Local
            } else {
                panic!("efi.rs defines {name}; classify it for transport choice");
            };
            assert_eq!(connect_completion(status), want, "{name}");
            seen.push(name);
        }
        for name in UNREACHABLE.iter().chain(LOCAL.iter()) {
            assert!(
                seen.contains(name),
                "{name} is classified but efi.rs does not define it"
            );
        }
    }

    /// Framing that could be read two ways is refused in the head, before any sizing.
    /// The head is accepted only when every line is valid (RFC 9112 sections 4 and 5); any
    /// malformed line refuses the whole response, whatever it says.
    #[test]
    fn every_head_line_must_be_valid() {
        let field = |h: &[u8]| {
            assert_eq!(
                parse_head(h),
                Err(ParseError::BadFieldLine),
                "{}",
                String::from_utf8_lossy(h)
            );
        };
        for h in [
            // An obsolete folded continuation of Content-Length: "5 6" is no length.
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n 6\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\t6\r\n\r\n",
            // A line with no colon.
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\ngarbage\r\n\r\n",
            // Whitespace before the colon, or inside the name.
            b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent Length: 5\r\n\r\n",
            // An empty name, and a name with a separator.
            b"HTTP/1.1 200 OK\r\n: 5\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX(y): 1\r\nContent-Length: 5\r\n\r\n",
            // A bare CR, a bare LF, a NUL and other control bytes in a value.
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\rX: y\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\nX: y\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\0b\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\x1bb\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\x7fb\r\nContent-Length: 5\r\n\r\n",
            // A control byte in a name.
            b"HTTP/1.1 200 OK\r\nX\x01: 1\r\nContent-Length: 5\r\n\r\n",
        ] {
            field(h);
        }
        let status = |h: &[u8]| {
            assert_eq!(
                parse_head(h),
                Err(ParseError::BadStatusLine),
                "{}",
                String::from_utf8_lossy(h)
            );
        };
        for h in [
            &b"HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.x 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 O\0K\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\rContent-Length: 0\r\n\r\n",
            b" HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            status(h);
        }
        // Valid: no reason, an empty reason, tabs and obs-text in values, an empty value,
        // optional whitespace around a value, and every tchar in a name.
        for h in [
            &b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.0 200 Okay\t\xe9\r\nX: a\tb \xff\r\nY:\r\nContent-Length:\t0 \r\n\r\n",
            b"HTTP/1.1 200 OK\r\n!#$%&'*+-.^_`|~09aZ: 1\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert_eq!(
                parse_head(h).map(|h| h.map(|h| (h.status, h.body))),
                Ok(Some((200, Body::Read(0)))),
                "{}",
                String::from_utf8_lossy(h)
            );
        }
    }

    #[test]
    fn framing_is_unambiguous() {
        let refuse =
            |h: &[u8], e| assert_eq!(parse_head(h), Err(e), "{}", String::from_utf8_lossy(h));
        refuse(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 50\r\n\r\n",
            ParseError::ConflictingLength,
        );
        refuse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            ParseError::TransferEncoding,
        );
        refuse(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: identity\r\n\r\n",
            ParseError::TransferEncoding,
        );
        refuse(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n",
            ParseError::BadLength,
        );
        refuse(
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n",
            ParseError::BadLength,
        );
        refuse(
            b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n",
            ParseError::BadLength,
        );
        refuse(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n", ParseError::NoLength);
        refuse(b"HTTP/1.1 204 No\r\n\r\n", ParseError::NoLength);
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\n")
                .map(|h| h.map(|h| h.body)),
            Ok(Some(Body::Read(5)))
        );
    }
}
