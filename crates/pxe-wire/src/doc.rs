//! The loader document, `pxe-wire 1` (SPEC Server and loader protocol, Document).
//!
//! Line based: a `pxe-wire 1` header line, header keys, then `entry <id>` blocks. Each line is a
//! key, one space, and its value. Blank lines and `#` lines are skipped, unknown keys ignored, and
//! an entry of an unknown kind is hidden, so a newer server can talk to an older loader. Anything a
//! known key carries is checked, and a document that breaks a rule is refused whole: the loader
//! then boots the local disk.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::location::{Location, LocationError};
use crate::sha256;

/// The largest document accepted, in bytes.
pub const MAX_DOCUMENT: usize = 64 * 1024;
/// The most entries a document may list, hidden ones included.
pub const MAX_ENTRIES: usize = 64;
/// The longest menu timeout and `auto` countdown, in seconds.
pub const MAX_TIMEOUT: u32 = 300;
/// The menu timeout when the document gives none.
pub const DEFAULT_TIMEOUT: u32 = 10;
pub const MAX_ID: usize = 64;
pub const MAX_LABEL: usize = 128;
pub const MAX_WORD: usize = 32;
pub const MAX_CMDLINE: usize = 4096;
pub const MAX_INITRDS: usize = 8;
/// The largest width or height `video-mode` may name.
pub const MAX_VIDEO_SIDE: u32 = 16384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Efi,
    Linux,
    LocalDisk,
    Exit,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Efi => "efi",
            Kind::Linux => "linux",
            Kind::LocalDisk => "local-disk",
            Kind::Exit => "exit",
        }
    }

    fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "efi" => Kind::Efi,
            "linux" => Kind::Linux,
            "local-disk" => Kind::LocalDisk,
            "exit" => Kind::Exit,
            _ => return None,
        })
    }
}

/// An image to fetch and the digest it must have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub location: Location,
    pub sha256: [u8; sha256::LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoMode {
    Unchanged,
    Max,
    Size { width: u32, height: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub label: String,
    pub kind: Kind,
    pub erases_disk: bool,
    pub confirm: Option<String>,
    pub efi: Option<Image>,
    pub kernel: Option<Image>,
    pub initrd: Vec<Image>,
    pub cmdline: String,
}

impl Entry {
    /// An entry of `kind` with its label equal to its id and nothing else set.
    pub fn new(id: &str, kind: Kind) -> Entry {
        Entry {
            id: String::from(id),
            label: String::from(id),
            kind,
            erases_disk: false,
            confirm: None,
            efi: None,
            kernel: None,
            initrd: Vec::new(),
            cmdline: String::new(),
        }
    }
}

/// A checked document. The default always names a `local-disk` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    timeout: u32,
    default: usize,
    auto: Option<(usize, u32)>,
    video_mode: VideoMode,
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocError {
    TooLarge,
    NotUtf8,
    /// The first line is not `pxe-wire 1`.
    Header,
    /// A known key whose value breaks its rule, with the 1-based line number.
    Line {
        line: usize,
        reason: &'static str,
    },
    TooManyEntries,
    DuplicateEntry(String),
    /// No `default`, or it names no visible entry.
    NoDefault,
    /// The default entry is not `local-disk`.
    DefaultNotLocalDisk,
    /// `auto` names no visible entry.
    UnknownAuto,
    /// An entry lacks the image its kind needs.
    MissingImage(String),
}

impl fmt::Display for DocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DocError::TooLarge => write!(f, "document over {MAX_DOCUMENT} bytes"),
            DocError::NotUtf8 => f.write_str("document is not UTF-8"),
            DocError::Header => f.write_str("first line is not `pxe-wire 1`"),
            DocError::Line { line, reason } => write!(f, "line {line}: {reason}"),
            DocError::TooManyEntries => write!(f, "more than {MAX_ENTRIES} entries"),
            DocError::DuplicateEntry(id) => write!(f, "entry `{id}` appears twice"),
            DocError::NoDefault => f.write_str("default names no entry"),
            DocError::DefaultNotLocalDisk => f.write_str("default entry is not local-disk"),
            DocError::UnknownAuto => f.write_str("auto names no entry"),
            DocError::MissingImage(id) => write!(f, "entry `{id}` lacks the image its kind needs"),
        }
    }
}

impl Document {
    /// Builds a document from parts, with the same checks `parse` applies.
    pub fn new(
        timeout: u32,
        default: &str,
        auto: Option<(&str, u32)>,
        video_mode: VideoMode,
        entries: Vec<Entry>,
    ) -> Result<Document, DocError> {
        if entries.len() > MAX_ENTRIES {
            return Err(DocError::TooManyEntries);
        }
        for (i, e) in entries.iter().enumerate() {
            check_entry(e).map_err(|reason| DocError::Line { line: 0, reason })?;
            if entries.iter().take(i).any(|o| o.id == e.id) {
                return Err(DocError::DuplicateEntry(e.id.clone()));
            }
            needs_image(e)?;
        }
        let find = |id: &str| entries.iter().position(|e| e.id == id);
        let default = find(default).ok_or(DocError::NoDefault)?;
        if entries.get(default).map(|e| e.kind) != Some(Kind::LocalDisk) {
            return Err(DocError::DefaultNotLocalDisk);
        }
        let auto = match auto {
            Some((id, s)) => Some((find(id).ok_or(DocError::UnknownAuto)?, s.min(MAX_TIMEOUT))),
            None => None,
        };
        Ok(Document {
            timeout: timeout.min(MAX_TIMEOUT),
            default,
            auto,
            video_mode,
            entries,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Document, DocError> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(DocError::TooLarge);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| DocError::NotUtf8)?;
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        if lines.next().map(|l| l.trim_end_matches([' ', '\t'])) != Some("pxe-wire 1") {
            return Err(DocError::Header);
        }
        let mut p = Parser::default();
        for (n, raw) in lines.enumerate() {
            p.line(n + 2, raw)?;
        }
        p.finish()
    }

    /// The canonical text, which `parse` reads back to an equal document.
    pub fn render(&self) -> String {
        let mut s = String::from("pxe-wire 1\n");
        let id = |i: usize| self.entries.get(i).map_or("", |e| e.id.as_str());
        let _ = writeln!(s, "timeout {}", self.timeout);
        let _ = writeln!(s, "default {}", id(self.default));
        if let Some((i, secs)) = self.auto {
            let _ = writeln!(s, "auto {} {secs}", id(i));
        }
        match self.video_mode {
            VideoMode::Unchanged => {}
            VideoMode::Max => s.push_str("video-mode max\n"),
            VideoMode::Size { width, height } => {
                let _ = writeln!(s, "video-mode {width}x{height}");
            }
        }
        for e in &self.entries {
            let _ = writeln!(s, "entry {}", e.id);
            let _ = writeln!(s, "label {}", e.label);
            let _ = writeln!(s, "kind {}", e.kind.as_str());
            if e.erases_disk {
                s.push_str("erases-disk yes\n");
            }
            if let Some(w) = &e.confirm {
                let _ = writeln!(s, "confirm {w}");
            }
            let image = |s: &mut String, key: &str, img: &Image| {
                let _ = writeln!(
                    s,
                    "{key} {} sha256={}",
                    img.location,
                    sha256::to_hex(&img.sha256)
                );
            };
            if let Some(img) = &e.efi {
                image(&mut s, "efi", img);
            }
            if let Some(img) = &e.kernel {
                image(&mut s, "kernel", img);
            }
            for img in &e.initrd {
                image(&mut s, "initrd", img);
            }
            if !e.cmdline.is_empty() {
                let _ = writeln!(s, "cmdline {}", e.cmdline);
            }
        }
        s
    }

    /// Menu timeout in seconds, at most `MAX_TIMEOUT`.
    pub fn timeout(&self) -> u32 {
        self.timeout
    }

    /// Index of the default entry, which is `local-disk`.
    pub fn default_index(&self) -> usize {
        self.default
    }

    /// The entry the `auto` line names and its countdown in seconds.
    pub fn auto(&self) -> Option<(usize, u32)> {
        self.auto
    }

    pub fn video_mode(&self) -> VideoMode {
        self.video_mode
    }

    /// The visible entries, in document order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn entry(&self, i: usize) -> Option<&Entry> {
        self.entries.get(i)
    }
}

#[derive(Default)]
struct Parser {
    timeout: Option<u32>,
    default: Option<String>,
    auto: Option<(String, u32)>,
    video_mode: Option<VideoMode>,
    seen: Vec<String>,
    entries: Vec<Entry>,
    current: Option<Partial>,
}

/// An entry being read. `kind` stays `None` for an unknown kind, which hides the entry.
struct Partial {
    entry: Entry,
    kind: Option<Kind>,
    keys: u32,
}

fn bad(line: usize, reason: &'static str) -> DocError {
    DocError::Line { line, reason }
}

impl Parser {
    fn line(&mut self, n: usize, raw: &str) -> Result<(), DocError> {
        let line = raw.trim_end_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if key == "entry" {
            self.close();
            if self.seen.len() >= MAX_ENTRIES {
                return Err(DocError::TooManyEntries);
            }
            check_id(value).map_err(|r| bad(n, r))?;
            if self.seen.iter().any(|s| s == value) {
                return Err(DocError::DuplicateEntry(String::from(value)));
            }
            self.seen.push(String::from(value));
            self.current = Some(Partial {
                entry: Entry::new(value, Kind::Exit),
                kind: None,
                keys: 0,
            });
            return Ok(());
        }
        match &mut self.current {
            Some(p) => p.key(n, key, value),
            None => self.header(n, key, value),
        }
    }

    fn header(&mut self, n: usize, key: &str, value: &str) -> Result<(), DocError> {
        let once = |set: bool| {
            if set {
                Err(bad(n, "key repeated"))
            } else {
                Ok(())
            }
        };
        match key {
            "timeout" => {
                once(self.timeout.is_some())?;
                self.timeout = Some(seconds(value).ok_or(bad(n, "timeout is not seconds"))?);
            }
            "default" => {
                once(self.default.is_some())?;
                check_id(value).map_err(|r| bad(n, r))?;
                self.default = Some(String::from(value));
            }
            "auto" => {
                once(self.auto.is_some())?;
                let (id, secs) = value
                    .split_once(' ')
                    .ok_or(bad(n, "auto needs an entry and seconds"))?;
                check_id(id).map_err(|r| bad(n, r))?;
                let secs = seconds(secs).ok_or(bad(n, "auto seconds are not seconds"))?;
                self.auto = Some((String::from(id), secs));
            }
            "video-mode" => {
                once(self.video_mode.is_some())?;
                self.video_mode = Some(
                    video_mode(value)
                        .ok_or(bad(n, "video-mode is not unchanged, max or <w>x<h>"))?,
                );
            }
            _ => {}
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(p) = self.current.take()
            && let Some(kind) = p.kind
        {
            let mut entry = p.entry;
            entry.kind = kind;
            self.entries.push(entry);
        }
    }

    fn finish(mut self) -> Result<Document, DocError> {
        self.close();
        let default = self.default.ok_or(DocError::NoDefault)?;
        Document::new(
            self.timeout.unwrap_or(DEFAULT_TIMEOUT),
            &default,
            self.auto.as_ref().map(|(id, s)| (id.as_str(), *s)),
            self.video_mode.unwrap_or(VideoMode::Unchanged),
            self.entries,
        )
    }
}

const K_LABEL: u32 = 1;
const K_KIND: u32 = 2;
const K_ERASES: u32 = 4;
const K_CONFIRM: u32 = 8;
const K_EFI: u32 = 16;
const K_KERNEL: u32 = 32;
const K_CMDLINE: u32 = 64;

impl Partial {
    fn key(&mut self, n: usize, key: &str, value: &str) -> Result<(), DocError> {
        let bit = match key {
            "label" => K_LABEL,
            "kind" => K_KIND,
            "erases-disk" => K_ERASES,
            "confirm" => K_CONFIRM,
            "efi" => K_EFI,
            "kernel" => K_KERNEL,
            "cmdline" => K_CMDLINE,
            "initrd" => 0,
            _ => return Ok(()),
        };
        if self.keys & bit != 0 {
            return Err(bad(n, "key repeated in entry"));
        }
        self.keys |= bit;
        let e = &mut self.entry;
        match key {
            "label" => {
                check_text(value, MAX_LABEL).map_err(|r| bad(n, r))?;
                e.label = String::from(value);
            }
            "kind" => self.kind = Kind::parse(value),
            "erases-disk" => {
                e.erases_disk = match value {
                    "yes" => true,
                    "no" => false,
                    _ => return Err(bad(n, "erases-disk is not yes or no")),
                }
            }
            "confirm" => {
                check_word(value).map_err(|r| bad(n, r))?;
                e.confirm = Some(String::from(value));
            }
            "efi" => e.efi = Some(image(value).map_err(|r| bad(n, r))?),
            "kernel" => e.kernel = Some(image(value).map_err(|r| bad(n, r))?),
            "initrd" => {
                if e.initrd.len() >= MAX_INITRDS {
                    return Err(bad(n, "too many initrd lines"));
                }
                e.initrd.push(image(value).map_err(|r| bad(n, r))?);
            }
            "cmdline" => {
                check_text(value, MAX_CMDLINE).map_err(|r| bad(n, r))?;
                e.cmdline = String::from(value);
            }
            _ => {}
        }
        Ok(())
    }
}

fn needs_image(e: &Entry) -> Result<(), DocError> {
    let ok = match e.kind {
        Kind::Efi => e.efi.is_some(),
        Kind::Linux => e.kernel.is_some(),
        Kind::LocalDisk | Kind::Exit => true,
    };
    if ok {
        Ok(())
    } else {
        Err(DocError::MissingImage(e.id.clone()))
    }
}

fn check_entry(e: &Entry) -> Result<(), &'static str> {
    check_id(&e.id)?;
    check_text(&e.label, MAX_LABEL)?;
    check_text(&e.cmdline, MAX_CMDLINE)?;
    if let Some(w) = &e.confirm {
        check_word(w)?;
    }
    if e.initrd.len() > MAX_INITRDS {
        return Err("too many initrd lines");
    }
    Ok(())
}

fn check_id(id: &str) -> Result<(), &'static str> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err("entry id is not 1 to 64 of A-Z a-z 0-9 - _ .")
    }
}

/// Text shown on the console or passed on: no control characters, which could move the cursor
/// or rewrite the screen.
fn check_text(s: &str, max: usize) -> Result<(), &'static str> {
    if s.len() > max {
        return Err("value too long");
    }
    if s.chars().any(char::is_control) {
        return Err("value has a control character");
    }
    Ok(())
}

/// A confirm word is typed on any keyboard, so it is ASCII letters and digits.
fn check_word(w: &str) -> Result<(), &'static str> {
    let ok = !w.is_empty() && w.len() <= MAX_WORD && w.bytes().all(|b| b.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err("confirm word is not 1 to 32 ASCII letters and digits")
    }
}

fn seconds(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok().map(|v| v.min(MAX_TIMEOUT))
}

fn video_mode(s: &str) -> Option<VideoMode> {
    match s {
        "unchanged" => return Some(VideoMode::Unchanged),
        "max" => return Some(VideoMode::Max),
        _ => {}
    }
    let (w, h) = s.split_once('x')?;
    let side = |v: &str| -> Option<u32> {
        if v.is_empty() || v.len() > 5 || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = v.parse().ok()?;
        (1..=MAX_VIDEO_SIDE).contains(&n).then_some(n)
    };
    Some(VideoMode::Size {
        width: side(w)?,
        height: side(h)?,
    })
}

fn image(value: &str) -> Result<Image, &'static str> {
    let mut parts = value.split(' ');
    let loc = parts.next().unwrap_or("");
    let hash = parts.next().ok_or("image needs `sha256=<hex>`")?;
    if parts.next().is_some() {
        return Err("image line has more than a location and a sha256");
    }
    let location = Location::parse(loc).map_err(|e| match e {
        LocationError::Scheme => "image location is not a path, http:// or tftp://",
        LocationError::Host => "image host is not an IPv4 address",
        LocationError::Port => "image port is not 1 to 65535",
        LocationError::Path => "image path is empty, too long or has a space or control character",
    })?;
    let hex = hash
        .strip_prefix("sha256=")
        .ok_or("image needs `sha256=<hex>`")?;
    let sha256 = sha256::from_hex(hex).ok_or("sha256 is not 64 hex digits")?;
    Ok(Image { location, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use proptest::prelude::*;

    const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn sample() -> String {
        format!(
            "pxe-wire 1\n\
             timeout 15\n\
             default local\n\
             auto debian 5\n\
             video-mode 800x600\n\
             \n\
             # a comment\n\
             entry local\n\
             label Boot from local disk\n\
             kind local-disk\n\
             entry debian\n\
             label Install Debian 13\n\
             kind efi\n\
             erases-disk yes\n\
             confirm erase\n\
             efi /p/debian/13/shimx64.efi sha256={HASH}\n\
             cmdline auto=true priority=critical\n\
             entry rescue\n\
             label Rescue\n\
             kind linux\n\
             kernel http://192.0.2.1/p/r/vmlinuz sha256={HASH}\n\
             initrd /p/r/initrd.img sha256={HASH}\n\
             initrd /p/r/extra.img sha256={HASH}\n"
        )
    }

    #[test]
    fn sample_parses_with_every_key() {
        let d = Document::parse(sample().as_bytes()).unwrap();
        assert_eq!(d.timeout(), 15);
        assert_eq!(d.default_index(), 0);
        assert_eq!(d.auto(), Some((1, 5)));
        assert_eq!(
            d.video_mode(),
            VideoMode::Size {
                width: 800,
                height: 600
            }
        );
        let e = d.entry(1).unwrap();
        assert_eq!(e.label, "Install Debian 13");
        assert!(e.erases_disk);
        assert_eq!(e.confirm.as_deref(), Some("erase"));
        assert_eq!(
            e.efi.as_ref().unwrap().location.to_string(),
            "/p/debian/13/shimx64.efi"
        );
        assert_eq!(e.cmdline, "auto=true priority=critical");
        assert_eq!(d.entry(2).unwrap().initrd.len(), 2);
    }

    #[test]
    fn render_round_trips() {
        let d = Document::parse(sample().as_bytes()).unwrap();
        assert_eq!(Document::parse(d.render().as_bytes()).unwrap(), d);
    }

    #[test]
    fn crlf_and_trailing_space_accepted() {
        let text = sample().replace('\n', " \r\n");
        assert_eq!(
            Document::parse(text.as_bytes()).unwrap(),
            Document::parse(sample().as_bytes()).unwrap()
        );
    }

    #[test]
    fn unknown_keys_ignored_and_unknown_kinds_hidden() {
        let text = format!(
            "pxe-wire 1\nfuture-key 1\ndefault local\nentry local\nkind local-disk\nshiny yes\nentry new\nkind teleport\nefi /x sha256={HASH}\n"
        );
        let d = Document::parse(text.as_bytes()).unwrap();
        assert_eq!(d.entries().len(), 1);
        assert_eq!(d.timeout(), DEFAULT_TIMEOUT);
    }

    #[test]
    fn default_must_be_local_disk() {
        let text =
            format!("pxe-wire 1\ndefault app\nentry app\nkind efi\nefi /a.efi sha256={HASH}\n");
        assert_eq!(
            Document::parse(text.as_bytes()),
            Err(DocError::DefaultNotLocalDisk)
        );
        assert_eq!(
            Document::parse(b"pxe-wire 1\nentry local\nkind local-disk\n"),
            Err(DocError::NoDefault)
        );
        assert_eq!(
            Document::parse(b"pxe-wire 1\ndefault gone\nentry local\nkind local-disk\n"),
            Err(DocError::NoDefault)
        );
    }

    #[test]
    fn timeouts_are_capped() {
        let d = Document::parse(
            b"pxe-wire 1\ntimeout 99999\ndefault l\nauto l 100000\nentry l\nkind local-disk\n",
        )
        .unwrap();
        assert_eq!(d.timeout(), MAX_TIMEOUT);
        assert_eq!(d.auto(), Some((0, MAX_TIMEOUT)));
    }

    #[test]
    fn bounds_and_refusals() {
        let base = "pxe-wire 1\ndefault l\nentry l\nkind local-disk\n";
        let cases: &[(&str, &str)] = &[
            ("timeout -1", "timeout"),
            ("timeout 1234567", "timeout"),
            ("video-mode 0x600", "video-mode"),
            ("video-mode 99999x1", "video-mode"),
            ("auto l", "auto"),
        ];
        for (line, what) in cases {
            let text = format!("pxe-wire 1\n{line}\ndefault l\nentry l\nkind local-disk\n");
            assert!(
                matches!(Document::parse(text.as_bytes()), Err(DocError::Line { .. })),
                "{what}"
            );
        }
        let entry_cases = [
            "label a\u{1b}[2Jb".to_string(),
            format!("label {}", "x".repeat(MAX_LABEL + 1)),
            "confirm two words".to_string(),
            "confirm".to_string(),
            "erases-disk maybe".to_string(),
            "efi /a.efi".to_string(),
            format!("efi /a.efi sha256={}", &HASH[1..]),
            format!("efi /a.efi sha256={HASH} extra"),
            format!("efi http://example.org/a.efi sha256={HASH}"),
            "label one\nlabel two".to_string(),
        ];
        for line in entry_cases {
            let text = format!("{base}entry x\nkind efi\n{line}\n");
            assert!(
                matches!(Document::parse(text.as_bytes()), Err(DocError::Line { .. })),
                "{line}"
            );
        }
        let ids = ["bad id", "", "a/b"];
        for id in ids {
            let text = format!("{base}entry {id}\nkind exit\n");
            assert!(Document::parse(text.as_bytes()).is_err(), "{id:?}");
        }
    }

    #[test]
    fn size_header_and_entry_caps() {
        let mut big = String::from("pxe-wire 1\ndefault l\nentry l\nkind local-disk\n");
        while big.len() <= MAX_DOCUMENT {
            big.push_str("# padding padding padding padding\n");
        }
        assert_eq!(Document::parse(big.as_bytes()), Err(DocError::TooLarge));
        assert_eq!(Document::parse(b"pxe-wire 2\n"), Err(DocError::Header));
        assert_eq!(Document::parse(b""), Err(DocError::Header));
        assert_eq!(Document::parse(&[0xff, 0xfe]), Err(DocError::NotUtf8));
        let mut many = String::from("pxe-wire 1\ndefault e0\n");
        for i in 0..=MAX_ENTRIES {
            let _ = write!(many, "entry e{i}\nkind local-disk\n");
        }
        assert_eq!(
            Document::parse(many.as_bytes()),
            Err(DocError::TooManyEntries)
        );
        let dup = "pxe-wire 1\ndefault l\nentry l\nkind local-disk\nentry l\nkind exit\n";
        assert_eq!(
            Document::parse(dup.as_bytes()),
            Err(DocError::DuplicateEntry("l".into()))
        );
    }

    #[test]
    fn kinds_need_their_images() {
        let text = "pxe-wire 1\ndefault l\nentry l\nkind local-disk\nentry k\nkind linux\n";
        assert_eq!(
            Document::parse(text.as_bytes()),
            Err(DocError::MissingImage("k".into()))
        );
    }

    #[test]
    fn new_applies_the_same_checks() {
        let mut app = Entry::new("app", Kind::Efi);
        assert_eq!(
            Document::new(
                10,
                "l",
                None,
                VideoMode::Unchanged,
                alloc::vec![Entry::new("l", Kind::LocalDisk), app.clone()]
            ),
            Err(DocError::MissingImage("app".into()))
        );
        app.efi = Some(Image {
            location: Location::parse("/a.efi").unwrap(),
            sha256: [0; 32],
        });
        app.label = "x\ny".into();
        assert!(
            Document::new(
                10,
                "l",
                None,
                VideoMode::Unchanged,
                alloc::vec![Entry::new("l", Kind::LocalDisk), app]
            )
            .is_err()
        );
    }

    proptest! {
        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = Document::parse(&bytes);
        }

        #[test]
        fn mutated_sample_never_panics(pos in 0usize..800, byte in any::<u8>(), cut in 0usize..900) {
            let mut b = sample().into_bytes();
            if let Some(x) = b.get_mut(pos) { *x = byte; }
            b.truncate(cut);
            if let Ok(d) = Document::parse(&b) {
                prop_assert_eq!(Document::parse(d.render().as_bytes()).unwrap(), d);
            }
        }
    }
}
