//! The loader's request targets on the server (SPEC HTTP routes).

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

/// The `/poll` answer that asks for a framebuffer capture.
pub const POLL_CAPTURE: &str = "screenshot";

#[allow(clippy::many_single_char_names)]
/// A MAC as a path segment: lowercase, hyphens, since `:` is refused in paths.
pub fn mac_segment(mac: &[u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}-{b:02x}-{c:02x}-{d:02x}-{e:02x}-{f:02x}")
}

/// `/v1/boot/<mac>/menu`, with the SMBIOS identity as query parameters when known. TFTP has no
/// query, so its request is the path alone.
pub fn menu(mac: &[u8; 6], uuid: Option<&str>, serial: Option<&str>) -> String {
    let mut s = format!("/v1/boot/{}/menu", mac_segment(mac));
    let mut sep = '?';
    for (key, value) in [("uuid", uuid), ("serial", serial)] {
        if let Some(v) = value {
            s.push(sep);
            s.push_str(key);
            s.push('=');
            percent_encode(&mut s, v);
            sep = '&';
        }
    }
    s
}

/// The reporting routes the loader posts to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    Event,
    Console,
    Screenshot,
}

pub fn report(mac: &[u8; 6], r: Report) -> String {
    let leaf = match r {
        Report::Event => "event",
        Report::Console => "console",
        Report::Screenshot => "screenshot",
    };
    format!("/v1/boot/{}/{leaf}", mac_segment(mac))
}

/// `/v1/boot/<mac>/poll?wait=<seconds>`
pub fn poll(mac: &[u8; 6], wait_seconds: u32) -> String {
    format!("/v1/boot/{}/poll?wait={wait_seconds}", mac_segment(mac))
}

/// Percent-encodes everything outside RFC 3986 unreserved characters.
pub fn percent_encode(out: &mut String, s: &str) {
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01];

    #[test]
    fn targets() {
        assert_eq!(menu(&MAC, None, None), "/v1/boot/52-54-00-e2-e0-01/menu");
        assert_eq!(
            menu(&MAC, Some("4c4c4544-0001"), Some("AB 12/x&y")),
            "/v1/boot/52-54-00-e2-e0-01/menu?uuid=4c4c4544-0001&serial=AB%2012%2Fx%26y"
        );
        assert_eq!(
            menu(&MAC, None, Some("s")),
            "/v1/boot/52-54-00-e2-e0-01/menu?serial=s"
        );
        assert_eq!(
            report(&MAC, Report::Screenshot),
            "/v1/boot/52-54-00-e2-e0-01/screenshot"
        );
        assert_eq!(poll(&MAC, 7), "/v1/boot/52-54-00-e2-e0-01/poll?wait=7");
    }
}
