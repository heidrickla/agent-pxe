//! The BOOTP/DHCP message: fixed header, magic cookie and options (RFC 2131, 2132, 3396).

use std::net::Ipv4Addr;

pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;
/// The DHCP magic cookie 99.130.83.99 (RFC 2132 section 2).
pub const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Octets before the magic cookie.
pub const HEADER_LEN: usize = 236;
/// The BOOTP minimum message size replies are padded to (RFC 951 section 3).
pub const MIN_MESSAGE_LEN: usize = 300;

const PAD: u8 = 0;
const END: u8 = 255;
const OVERLOAD: u8 = 52;

/// Options by code, in order of first appearance; repeated instances already concatenated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options(Vec<(u8, Vec<u8>)>);

impl Options {
    pub fn new() -> Options {
        Options(Vec::new())
    }

    pub fn get(&self, code: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    /// Replaces the value of `code`, or appends it.
    pub fn set(&mut self, code: u8, value: impl Into<Vec<u8>>) {
        let value = value.into();
        match self.0.iter_mut().find(|(c, _)| *c == code) {
            Some(slot) => slot.1 = value,
            None => self.0.push((code, value)),
        }
    }

    /// Appends to the value of `code`, as a repeated instance does (RFC 3396).
    pub fn extend(&mut self, code: u8, more: &[u8]) {
        match self.0.iter_mut().find(|(c, _)| *c == code) {
            Some(slot) => slot.1.extend_from_slice(more),
            None => self.0.push((code, more.to_vec())),
        }
    }

    pub fn remove(&mut self, code: u8) -> Option<Vec<u8>> {
        let at = self.0.iter().position(|(c, _)| *c == code)?;
        Some(self.0.remove(at).1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u8, &[u8])> {
        self.0.iter().map(|(c, v)| (*c, v.as_slice()))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One BOOTP/DHCP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    /// Zeroed when option overload carried options in it.
    pub sname: [u8; 64],
    /// Zeroed when option overload carried options in it.
    pub file: [u8; 128],
    pub options: Options,
}

impl Packet {
    /// An all-zero message with no options.
    pub fn empty() -> Packet {
        Packet {
            op: 0,
            htype: 0,
            hlen: 0,
            hops: 0,
            xid: 0,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0; 16],
            sname: [0; 64],
            file: [0; 128],
            options: Options::new(),
        }
    }

    /// The `file` field up to its first NUL.
    pub fn file_name(&self) -> &[u8] {
        let end = self
            .file
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.file.len());
        self.file.get(..end).unwrap_or_default()
    }
}

/// Why a message did not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than the fixed header and magic cookie.
    Truncated { len: usize },
    /// The four octets after the header are not 99.130.83.99.
    BadCookie,
    /// An option's length runs past the end of its field.
    OptionOverrun { code: u8, field: Field },
    /// Option 52 is not one octet of 1, 2 or 3.
    BadOverload,
}

/// The field an option was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Options,
    File,
    Sname,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::Truncated { len } => write!(f, "message truncated at {len} octets"),
            ParseError::BadCookie => f.write_str("no DHCP magic cookie"),
            ParseError::OptionOverrun { code, field } => {
                write!(f, "option {code} runs past the end of the {field:?} field")
            }
            ParseError::BadOverload => f.write_str("malformed option overload (52)"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Why a message could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// Pad, end and overload are framing, never values.
    ReservedOption(u8),
}

impl core::fmt::Display for BuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BuildError::ReservedOption(code) => write!(f, "option {code} is framing, not a value"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Reads the fixed-size field at `at`; the caller has checked the header length.
fn field<const N: usize>(buf: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(src) = buf.get(at..at + N) {
        out.copy_from_slice(src);
    }
    out
}

/// Appends the options of one field to `into`, concatenating repeats (RFC 3396). A field ends
/// at its end option or at its last octet; an option that runs past it is an error.
fn read_options(region: &[u8], field: Field, into: &mut Options) -> Result<(), ParseError> {
    let mut rest = region;
    while let Some((&code, tail)) = rest.split_first() {
        match code {
            PAD => rest = tail,
            END => return Ok(()),
            _ => {
                let overrun = ParseError::OptionOverrun { code, field };
                let (&len, tail) = tail.split_first().ok_or(overrun.clone())?;
                let len = usize::from(len);
                let value = tail.get(..len).ok_or(overrun)?;
                into.extend(code, value);
                rest = tail.get(len..).unwrap_or_default();
            }
        }
    }
    Ok(())
}

/// Parses one message.
pub fn parse(buf: &[u8]) -> Result<Packet, ParseError> {
    let options_at = HEADER_LEN + MAGIC_COOKIE.len();
    if buf.len() < options_at {
        return Err(ParseError::Truncated { len: buf.len() });
    }
    if field::<4>(buf, HEADER_LEN) != MAGIC_COOKIE {
        return Err(ParseError::BadCookie);
    }
    let [op, htype, hlen, hops] = field::<4>(buf, 0);
    let mut packet = Packet {
        op,
        htype,
        hlen,
        hops,
        xid: u32::from_be_bytes(field(buf, 4)),
        secs: u16::from_be_bytes(field(buf, 8)),
        flags: u16::from_be_bytes(field(buf, 10)),
        ciaddr: Ipv4Addr::from(field::<4>(buf, 12)),
        yiaddr: Ipv4Addr::from(field::<4>(buf, 16)),
        siaddr: Ipv4Addr::from(field::<4>(buf, 20)),
        giaddr: Ipv4Addr::from(field::<4>(buf, 24)),
        chaddr: field(buf, 28),
        sname: field(buf, 44),
        file: field(buf, 108),
        options: Options::new(),
    };
    read_options(
        buf.get(options_at..).unwrap_or_default(),
        Field::Options,
        &mut packet.options,
    )?;
    // Overload is framing: it says where more options are, then it is dropped (RFC 2132 9.3).
    if let Some(overload) = packet.options.remove(OVERLOAD) {
        let flags = match overload.as_slice() {
            [v @ 1..=3] => *v,
            _ => return Err(ParseError::BadOverload),
        };
        let mut more = Options::new();
        if flags & 1 != 0 {
            read_options(&packet.file, Field::File, &mut more)?;
            packet.file = [0; 128];
        }
        if flags & 2 != 0 {
            read_options(&packet.sname, Field::Sname, &mut more)?;
            packet.sname = [0; 64];
        }
        more.remove(OVERLOAD);
        for (code, value) in more.iter() {
            packet.options.extend(code, value);
        }
    }
    Ok(packet)
}

/// Builds one message: header, cookie, options (values over 255 octets split into repeated
/// instances), end, then padding to the BOOTP minimum.
pub fn build(packet: &Packet) -> Result<Vec<u8>, BuildError> {
    let framing = packet
        .options
        .iter()
        .find(|(c, _)| matches!(*c, PAD | END | OVERLOAD));
    if let Some((code, _)) = framing {
        return Err(BuildError::ReservedOption(code));
    }
    Ok(encode(packet))
}

/// Encodes a packet whose options hold no framing codes.
pub(crate) fn encode(packet: &Packet) -> Vec<u8> {
    let mut out = Vec::with_capacity(MIN_MESSAGE_LEN);
    out.extend_from_slice(&[packet.op, packet.htype, packet.hlen, packet.hops]);
    out.extend_from_slice(&packet.xid.to_be_bytes());
    out.extend_from_slice(&packet.secs.to_be_bytes());
    out.extend_from_slice(&packet.flags.to_be_bytes());
    for addr in [packet.ciaddr, packet.yiaddr, packet.siaddr, packet.giaddr] {
        out.extend_from_slice(&addr.octets());
    }
    out.extend_from_slice(&packet.chaddr);
    out.extend_from_slice(&packet.sname);
    out.extend_from_slice(&packet.file);
    out.extend_from_slice(&MAGIC_COOKIE);
    for (code, value) in packet.options.iter() {
        if value.is_empty() {
            out.extend_from_slice(&[code, 0]);
        }
        for chunk in value.chunks(255) {
            out.push(code);
            out.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(chunk);
        }
    }
    out.push(END);
    if out.len() < MIN_MESSAGE_LEN {
        out.resize(MIN_MESSAGE_LEN, PAD);
    }
    out
}
