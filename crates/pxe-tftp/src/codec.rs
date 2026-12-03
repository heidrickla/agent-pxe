//! TFTP packets (RFC 1350 section 5, RFC 2347).

/// TFTP error codes (RFC 1350, RFC 2347).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    NotDefined = 0,
    FileNotFound = 1,
    AccessViolation = 2,
    IllegalOperation = 4,
    UnknownTransferId = 5,
    OptionRefused = 8,
}

/// A read or write request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// As sent; `served-root` decides whether it is a valid path.
    pub filename: Vec<u8>,
    /// Lowercased.
    pub mode: String,
    /// Names lowercased, in order.
    pub options: Vec<(String, String)>,
}

/// One TFTP packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Rrq(Request),
    Wrq(Request),
    Data { block: u16, data: Vec<u8> },
    Ack(u16),
    Error { code: u16, message: String },
    Oack(Vec<(String, String)>),
}

/// Why a packet did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    UnknownOpcode(u16),
    /// A string field without its NUL, an unpaired option or a non-ASCII mode or option.
    BadString,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::Truncated => f.write_str("packet truncated"),
            ParseError::UnknownOpcode(op) => write!(f, "unknown opcode {op}"),
            ParseError::BadString => f.write_str("malformed string field"),
        }
    }
}

impl std::error::Error for ParseError {}

const RRQ: u16 = 1;
const WRQ: u16 = 2;
const DATA: u16 = 3;
const ACK: u16 = 4;
const ERROR: u16 = 5;
const OACK: u16 = 6;

/// Splits NUL-terminated strings; the last must be terminated too.
fn strings(body: &[u8]) -> Result<Vec<&[u8]>, ParseError> {
    let Some((&0, init)) = body.split_last() else {
        return Err(ParseError::BadString);
    };
    Ok(init.split(|b| *b == 0).collect())
}

fn ascii_lower(field: &[u8]) -> Result<String, ParseError> {
    let text = core::str::from_utf8(field).map_err(|_| ParseError::BadString)?;
    if !text.is_ascii() {
        return Err(ParseError::BadString);
    }
    Ok(text.to_ascii_lowercase())
}

fn pairs(fields: &[&[u8]]) -> Result<Vec<(String, String)>, ParseError> {
    let (chunks, odd) = fields.as_chunks::<2>();
    if !odd.is_empty() {
        return Err(ParseError::BadString);
    }
    chunks
        .iter()
        .map(|[name, value]| Ok((ascii_lower(name)?, ascii_lower(value)?)))
        .collect()
}

fn request(body: &[u8]) -> Result<Request, ParseError> {
    let fields = strings(body)?;
    let [filename, mode, options @ ..] = fields.as_slice() else {
        return Err(ParseError::BadString);
    };
    Ok(Request {
        filename: filename.to_vec(),
        mode: ascii_lower(mode)?,
        options: pairs(options)?,
    })
}

/// Parses one packet.
pub fn parse(buf: &[u8]) -> Result<Packet, ParseError> {
    let Some((&[hi, lo], body)) = buf.split_first_chunk::<2>() else {
        return Err(ParseError::Truncated);
    };
    let number = |body: &[u8]| -> Result<(u16, Vec<u8>), ParseError> {
        let (&[hi, lo], rest) = body.split_first_chunk::<2>().ok_or(ParseError::Truncated)?;
        Ok((u16::from_be_bytes([hi, lo]), rest.to_vec()))
    };
    match u16::from_be_bytes([hi, lo]) {
        RRQ => Ok(Packet::Rrq(request(body)?)),
        WRQ => Ok(Packet::Wrq(request(body)?)),
        DATA => number(body).map(|(block, data)| Packet::Data { block, data }),
        ACK => number(body).map(|(block, _)| Packet::Ack(block)),
        ERROR => {
            let (code, rest) = number(body)?;
            let text = strings(&rest)?;
            let message = text
                .first()
                .map(|m| String::from_utf8_lossy(m).into_owned());
            Ok(Packet::Error {
                code,
                message: message.unwrap_or_default(),
            })
        }
        OACK => Ok(Packet::Oack(pairs(&strings(body)?)?)),
        op => Err(ParseError::UnknownOpcode(op)),
    }
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(s);
    out.push(0);
}

/// Encodes one packet.
pub fn encode(packet: &Packet) -> Vec<u8> {
    let mut out = Vec::new();
    let mut request = |op: u16, r: &Request| {
        out.extend_from_slice(&op.to_be_bytes());
        put_str(&mut out, &r.filename);
        put_str(&mut out, r.mode.as_bytes());
        for (k, v) in &r.options {
            put_str(&mut out, k.as_bytes());
            put_str(&mut out, v.as_bytes());
        }
    };
    match packet {
        Packet::Rrq(r) => request(RRQ, r),
        Packet::Wrq(r) => request(WRQ, r),
        Packet::Data { block, data } => {
            out.extend_from_slice(&DATA.to_be_bytes());
            out.extend_from_slice(&block.to_be_bytes());
            out.extend_from_slice(data);
        }
        Packet::Ack(block) => {
            out.extend_from_slice(&ACK.to_be_bytes());
            out.extend_from_slice(&block.to_be_bytes());
        }
        Packet::Error { code, message } => {
            out.extend_from_slice(&ERROR.to_be_bytes());
            out.extend_from_slice(&code.to_be_bytes());
            put_str(&mut out, message.as_bytes());
        }
        Packet::Oack(options) => {
            out.extend_from_slice(&OACK.to_be_bytes());
            for (k, v) in options {
                put_str(&mut out, k.as_bytes());
                put_str(&mut out, v.as_bytes());
            }
        }
    }
    out
}

/// An error packet.
pub fn error(code: ErrorCode, message: &str) -> Vec<u8> {
    encode(&Packet::Error {
        code: code as u16,
        message: message.to_owned(),
    })
}
