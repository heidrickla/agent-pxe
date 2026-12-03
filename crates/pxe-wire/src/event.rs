//! Loader events and console posts (SPEC Server and loader protocol, Events and Console).
//!
//! An event body is one line of text: the kind, a space, and a detail. The detail is free text
//! with control characters replaced by spaces, so one event is always one stored line.

use alloc::string::String;
use core::fmt;

/// The largest event body, matching the server's route cap.
pub const MAX_EVENT: usize = 4 * 1024;
/// The largest console post, matching the server's route cap.
pub const MAX_CONSOLE_POST: usize = 64 * 1024;
/// The loader posts its console buffer at each step and whenever this much is buffered.
pub const CONSOLE_FLUSH: usize = 4 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    LoaderStarted,
    MenuShown,
    EntryChosen,
    Fetch,
    HashMismatch,
    Chainload,
    Error,
}

impl EventKind {
    pub const ALL: [EventKind; 7] = [
        EventKind::LoaderStarted,
        EventKind::MenuShown,
        EventKind::EntryChosen,
        EventKind::Fetch,
        EventKind::HashMismatch,
        EventKind::Chainload,
        EventKind::Error,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::LoaderStarted => "loader-started",
            EventKind::MenuShown => "menu-shown",
            EventKind::EntryChosen => "entry-chosen",
            EventKind::Fetch => "fetch",
            EventKind::HashMismatch => "hash-mismatch",
            EventKind::Chainload => "chainload",
            EventKind::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<EventKind> {
        EventKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The body for one event, cut to `MAX_EVENT` bytes on a character boundary.
pub fn render(kind: EventKind, detail: &str) -> String {
    let mut s = String::with_capacity(kind.as_str().len() + 1 + detail.len());
    s.push_str(kind.as_str());
    if !detail.is_empty() {
        s.push(' ');
        for c in detail.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if s.len() + c.len_utf8() > MAX_EVENT {
                break;
            }
            s.push(c);
        }
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    TooLarge,
    NotUtf8,
    UnknownKind,
    /// A control character in the body, which `render` never sends.
    Control,
}

/// Reads an event body back into its kind and detail.
pub fn parse(body: &[u8]) -> Result<(EventKind, &str), EventError> {
    if body.len() > MAX_EVENT {
        return Err(EventError::TooLarge);
    }
    let text = core::str::from_utf8(body).map_err(|_| EventError::NotUtf8)?;
    if text.chars().any(char::is_control) {
        return Err(EventError::Control);
    }
    let (kind, detail) = text.split_once(' ').unwrap_or((text, ""));
    let kind = EventKind::parse(kind).ok_or(EventError::UnknownKind)?;
    Ok((kind, detail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn round_trip_every_kind() {
        for k in EventKind::ALL {
            let body = render(k, "detail with spaces");
            assert_eq!(parse(body.as_bytes()), Ok((k, "detail with spaces")));
            assert_eq!(parse(render(k, "").as_bytes()), Ok((k, "")));
        }
    }

    #[test]
    fn controls_become_spaces_and_length_is_capped() {
        let body = render(EventKind::Error, "a\nb\r\u{1b}c");
        assert_eq!(body, "error a b  c");
        let long = "é".repeat(MAX_EVENT);
        let body = render(EventKind::Error, &long);
        assert!(body.len() <= MAX_EVENT);
        assert!(parse(body.as_bytes()).is_ok());
    }

    #[test]
    fn refusals() {
        assert_eq!(parse(b"teleport x"), Err(EventError::UnknownKind));
        assert_eq!(parse(b"error a\nb"), Err(EventError::Control));
        assert_eq!(parse(&[0xff]), Err(EventError::NotUtf8));
        let big = "x".repeat(MAX_EVENT + 1);
        assert_eq!(parse(big.as_bytes()), Err(EventError::TooLarge));
        assert_eq!(EventKind::HashMismatch.to_string(), "hash-mismatch");
    }
}
