//! Where an image or document is fetched from.
//!
//! A server-relative path is fetched from the loader's own server with its transport. Absolute
//! locations name an IPv4 literal: the boot path has no resolver.

use alloc::string::String;
use core::fmt;

/// The longest path accepted.
pub const MAX_PATH: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// `/path` on the loader's server, over its transport.
    Path(String),
    /// `http://a.b.c.d[:port]/path`
    Http {
        host: [u8; 4],
        port: u16,
        path: String,
    },
    /// `tftp://a.b.c.d/path`
    Tftp { host: [u8; 4], path: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationError {
    Scheme,
    Host,
    Port,
    Path,
}

impl fmt::Display for LocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LocationError::Scheme => "not a path, http:// or tftp:// location",
            LocationError::Host => "host is not an IPv4 address",
            LocationError::Port => "port is not 1 to 65535",
            LocationError::Path => "path is empty, too long or has a space or control character",
        })
    }
}

impl Location {
    pub fn parse(s: &str) -> Result<Location, LocationError> {
        if s.starts_with('/') {
            return Ok(Location::Path(path(s)?));
        }
        if let Some(rest) = s.strip_prefix("http://") {
            let (authority, p) = split_authority(rest)?;
            let (host, port) = match authority.split_once(':') {
                Some((h, port)) => (h, parse_port(port)?),
                None => (authority, 80),
            };
            return Ok(Location::Http {
                host: parse_ipv4(host).ok_or(LocationError::Host)?,
                port,
                path: path(p)?,
            });
        }
        if let Some(rest) = s.strip_prefix("tftp://") {
            let (authority, p) = split_authority(rest)?;
            return Ok(Location::Tftp {
                host: parse_ipv4(authority).ok_or(LocationError::Host)?,
                path: path(p)?,
            });
        }
        Err(LocationError::Scheme)
    }

    /// The path part, which every location has.
    pub fn path(&self) -> &str {
        match self {
            Location::Path(p) | Location::Http { path: p, .. } | Location::Tftp { path: p, .. } => {
                p
            }
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Location::Path(p) => f.write_str(p),
            Location::Http { host, port, path } => {
                f.write_str("http://")?;
                write_ipv4(f, *host)?;
                if *port != 80 {
                    write!(f, ":{port}")?;
                }
                f.write_str(path)
            }
            Location::Tftp { host, path } => {
                f.write_str("tftp://")?;
                write_ipv4(f, *host)?;
                f.write_str(path)
            }
        }
    }
}

/// Writes a dotted quad.
pub fn write_ipv4(out: &mut impl fmt::Write, ip: [u8; 4]) -> fmt::Result {
    let [first, second, third, fourth] = ip;
    write!(out, "{first}.{second}.{third}.{fourth}")
}

fn split_authority(rest: &str) -> Result<(&str, &str), LocationError> {
    let at = rest.find('/').ok_or(LocationError::Path)?;
    Ok(rest.split_at(at))
}

fn path(p: &str) -> Result<String, LocationError> {
    let ok = p.starts_with('/') && p.len() <= MAX_PATH && p.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(String::from(p))
    } else {
        Err(LocationError::Path)
    }
}

fn parse_port(s: &str) -> Result<u16, LocationError> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LocationError::Port);
    }
    match s.parse::<u16>() {
        Ok(0) | Err(_) => Err(LocationError::Port),
        Ok(p) => Ok(p),
    }
}

/// Parses a dotted quad: four decimal parts of one to three digits, each at most 255.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *o = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn forms_parse_and_render_back() {
        for s in [
            "/p/testapp/1/testapp.efi",
            "http://192.0.2.1/p/x.efi",
            "http://192.0.2.1:8080/p/x.efi?y=1",
            "tftp://192.0.2.2/v1/boot/52-54-00-e2-e0-01/menu",
        ] {
            let l = Location::parse(s).unwrap();
            assert_eq!(l.to_string(), s);
        }
        assert_eq!(
            Location::parse("http://192.0.2.2/a").unwrap(),
            Location::Http {
                host: [192, 0, 2, 2],
                port: 80,
                path: "/a".into()
            }
        );
    }

    #[test]
    fn refusals() {
        use LocationError::*;
        for (s, e) in [
            ("ftp://1.2.3.4/x", Scheme),
            ("x", Scheme),
            ("http://host.example/x", Host),
            ("http://1.2.3/x", Host),
            ("http://1.2.3.4.5/x", Host),
            ("http://256.1.1.1/x", Host),
            ("http://1.2.3.4:0/x", Port),
            ("http://1.2.3.4:65536/x", Port),
            ("http://1.2.3.4:/x", Port),
            ("http://1.2.3.4", Path),
            ("/a b", Path),
            ("/a\u{1b}[2J", Path),
        ] {
            assert_eq!(Location::parse(s), Err(e), "{s}");
        }
        let long = alloc::format!("/{}", "a".repeat(MAX_PATH));
        assert_eq!(Location::parse(&long), Err(Path));
    }
}
