//! Single byte ranges with `If-Range` (RFC 9110 sections 13.1.5 and 14).

/// What to send for a GET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeAnswer {
    /// 200 with the whole representation.
    Full,
    /// 206 with octets `start..=end`.
    Partial { start: u64, end: u64 },
    /// 416 with `Content-Range: bytes */len`.
    Unsatisfiable,
}

/// One `first-last`, `first-` or `-suffix` range spec.
enum Spec {
    From(u64, Option<u64>),
    Suffix(u64),
}

fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_spec(text: &str) -> Option<Spec> {
    let (first, last) = text.trim().split_once('-')?;
    let (first, last) = (first.trim(), last.trim());
    if first.is_empty() {
        return digits(last).map(Spec::Suffix);
    }
    let first = digits(first)?;
    if last.is_empty() {
        return Some(Spec::From(first, None));
    }
    let last = digits(last)?;
    (first <= last).then_some(Spec::From(first, Some(last)))
}

/// An `If-Range` validator matches only a strong ETag equal to ours, or a date equal to
/// our `Last-Modified`.
fn if_range_holds(value: &str, etag: Option<&str>, last_modified: Option<&str>) -> bool {
    let value = value.trim();
    if value.starts_with("W/") {
        return false;
    }
    if value.starts_with('"') {
        return etag == Some(value);
    }
    last_modified == Some(value)
}

/// Evaluates `Range` and `If-Range` against a representation of `len` octets with these
/// validators. One range is served; several, or a header that does not parse, get the whole.
pub fn evaluate(
    range: Option<&str>,
    if_range: Option<&str>,
    len: u64,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> RangeAnswer {
    let Some(range) = range else {
        return RangeAnswer::Full;
    };
    if if_range.is_some_and(|v| !if_range_holds(v, etag, last_modified)) {
        return RangeAnswer::Full;
    }
    let Some((unit, set)) = range.split_once('=') else {
        return RangeAnswer::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") || set.contains(',') {
        return RangeAnswer::Full;
    }
    match parse_spec(set) {
        None => RangeAnswer::Full,
        Some(Spec::From(first, _)) if first >= len => RangeAnswer::Unsatisfiable,
        Some(Spec::From(first, last)) => RangeAnswer::Partial {
            start: first,
            end: last.map_or(len - 1, |l| l.min(len - 1)),
        },
        Some(Spec::Suffix(0)) => RangeAnswer::Unsatisfiable,
        Some(Spec::Suffix(_)) if len == 0 => RangeAnswer::Unsatisfiable,
        Some(Spec::Suffix(n)) => RangeAnswer::Partial {
            start: len.saturating_sub(n),
            end: len - 1,
        },
    }
}
