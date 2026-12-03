//! The reporting routes (SPEC HTTP routes): which method and body cap each takes, and the
//! interface to whatever stores what is posted.

use std::net::SocketAddr;
use std::time::Duration;

use pxe_model::Mac;

/// One reporting route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportKind {
    /// `POST /v1/boot/<mac>/event`
    BootEvent,
    /// `POST /v1/boot/<mac>/console`
    BootConsole,
    /// `POST /v1/boot/<mac>/screenshot`
    BootScreenshot,
    /// `POST /v1/jobs/<job>/phone-home`
    PhoneHome,
    /// `PUT /v1/jobs/<job>/log`, a stream
    Log,
    /// `POST /v1/jobs/<job>/report`
    InstallerReport,
    /// `POST /v1/jobs/<job>/screenshot`
    JobScreenshot,
    /// `POST /v1/jobs/<job>/disks`
    Disks,
    /// `POST /v1/jobs/<job>/capture`, a stream
    Capture,
}

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;

impl ReportKind {
    /// The one method the route takes.
    pub fn method(self) -> &'static str {
        match self {
            ReportKind::Log => "PUT",
            _ => "POST",
        }
    }

    /// The body cap the HTTP layer enforces; `None` for streams, whose intake caps them.
    pub fn cap(self) -> Option<u64> {
        match self {
            ReportKind::BootEvent | ReportKind::PhoneHome => Some(4 * KIB),
            ReportKind::BootConsole | ReportKind::InstallerReport | ReportKind::Disks => {
                Some(64 * KIB)
            }
            ReportKind::BootScreenshot | ReportKind::JobScreenshot => Some(16 * MIB),
            ReportKind::Log | ReportKind::Capture => None,
        }
    }

    /// Streams take chunked bodies; the others need `Content-Length`.
    pub fn streamed(self) -> bool {
        self.cap().is_none()
    }

    /// The last path component.
    pub fn name(self) -> &'static str {
        match self {
            ReportKind::BootEvent => "event",
            ReportKind::BootConsole => "console",
            ReportKind::BootScreenshot | ReportKind::JobScreenshot => "screenshot",
            ReportKind::PhoneHome => "phone-home",
            ReportKind::Log => "log",
            ReportKind::InstallerReport => "report",
            ReportKind::Disks => "disks",
            ReportKind::Capture => "capture",
        }
    }
}

/// Whose report it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    Mac(Mac),
    Job(String),
}

/// A reporting request, before its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub kind: ReportKind,
    pub subject: Subject,
    pub query: Vec<(String, String)>,
    /// Names lowercased.
    pub headers: Vec<(String, String)>,
    pub peer: SocketAddr,
}

/// The answer to a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    /// A status with its reason phrase as a plain-text body.
    pub fn status(status: u16) -> Response {
        Response {
            status,
            content_type: "text/plain; charset=utf-8",
            body: format!("{status} {}\n", reason(status)).into_bytes(),
        }
    }
}

/// How a body ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEnd {
    /// The whole body arrived.
    Complete,
    /// Nothing arrived within the bound on silence.
    Idle,
    /// The body passed its total bound (a capped body's transfer time, a stream's job life
    /// or the configured maximum) while still arriving.
    Expired,
    /// The client went away, or sent a malformed body, or the intake refused more.
    Broken,
}

/// Receives one report's body as it arrives.
///
/// Each call is one blocking call on the body's bound (SPEC, Waits): the server measures it,
/// and a call that returns after the body's end is dropped. What it does inside is the
/// implementor's; it should return well within the time a body is given.
pub trait Intake: Send {
    /// More of the body. An error status stops the request with that status (a stream past
    /// its job's cap answers 413). A chunk that returns after the end ends the body
    /// `Expired` with 408; the store keeps what it took.
    fn chunk(&mut self, data: &[u8]) -> Result<(), u16>;
    /// The body ended; the response for a complete body. When a complete body's finish
    /// returns after the end, the store has the report but the client is answered 408 and
    /// the connection closes: delivery is at-least-once, so a client retries, and a store
    /// must take a repeated report (same subject and kind) as the same report. For any
    /// other end the outcome is already decided and the response is not used.
    fn finish(self: Box<Self>, end: StreamEnd) -> Response;
}

/// An admitted stream: its intake and the time left in the life of the job it belongs to.
/// The stream ends then at the latest (and never past the configured maximum); a stream
/// with no job life cannot be admitted.
pub struct Stream {
    pub intake: Box<dyn Intake>,
    pub life: Duration,
}

impl core::fmt::Debug for Stream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stream")
            .field("life", &self.life)
            .finish_non_exhaustive()
    }
}

/// Whatever stores reports. Admission (`open`, `open_stream`) runs after the head is read
/// and before the body's end is fixed, so no bound covers it: it must decide without
/// blocking (no network waits).
pub trait Reports: Send + Sync {
    /// Takes a report on a capped route, or refuses it with a status before any of its
    /// body is read.
    fn open(&self, report: &Report) -> Result<Box<dyn Intake>, u16>;
    /// Takes a streamed report (log, capture) with its job's life, or refuses it.
    fn open_stream(&self, report: &Report) -> Result<Stream, u16>;
}

/// Where a request goes, for any method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteMatch {
    /// A reporting route asked with its method.
    Report(ReportKind, Subject),
    /// A path asked with a method it does not take: a reporting route with anything but
    /// its method (GET and HEAD included), any other path with anything but GET or HEAD.
    WrongMethod { allow: &'static str },
    /// Any other path asked with GET or HEAD: a file.
    Fetch,
}

/// The one path classifier: the reporting route a normalized path names, whatever the
/// method. A path that is not a reporting route is a file path.
pub fn classify(components: &[String]) -> Option<(ReportKind, Subject)> {
    let [v1, scope, id, leaf] = components else {
        return None;
    };
    if v1 != "v1" {
        return None;
    }
    let kind = match (scope.as_str(), leaf.as_str()) {
        ("boot", "event") => ReportKind::BootEvent,
        ("boot", "console") => ReportKind::BootConsole,
        ("boot", "screenshot") => ReportKind::BootScreenshot,
        ("jobs", "phone-home") => ReportKind::PhoneHome,
        ("jobs", "log") => ReportKind::Log,
        ("jobs", "report") => ReportKind::InstallerReport,
        ("jobs", "screenshot") => ReportKind::JobScreenshot,
        ("jobs", "disks") => ReportKind::Disks,
        ("jobs", "capture") => ReportKind::Capture,
        _ => return None,
    };
    let subject = if scope == "boot" {
        Subject::Mac(id.parse::<Mac>().ok()?)
    } else {
        Subject::Job(id.clone())
    };
    Some((kind, subject))
}

/// The method check on a classified path.
pub fn method_check(method: &str, class: Option<(ReportKind, Subject)>) -> RouteMatch {
    match class {
        Some((kind, subject)) if method == kind.method() => RouteMatch::Report(kind, subject),
        Some((kind, _)) => RouteMatch::WrongMethod {
            allow: kind.method(),
        },
        None if matches!(method, "GET" | "HEAD") => RouteMatch::Fetch,
        None => RouteMatch::WrongMethod { allow: "GET, HEAD" },
    }
}

/// Classifies a normalized path, then checks the method against it.
pub fn route(method: &str, components: &[String]) -> RouteMatch {
    method_check(method, classify(components))
}

/// The reason phrase of the statuses this server sends.
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}
