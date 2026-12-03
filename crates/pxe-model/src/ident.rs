//! Machine identities: MAC addresses and SMBIOS UUIDs.

use core::fmt;
use core::str::FromStr;

/// A 48-bit Ethernet MAC address, written `aa:bb:cc:dd:ee:ff`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

/// A machine UUID held in its canonical (RFC 9562) byte order, as `dmidecode` and vCenter print it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid(pub [u8; 16]);

/// A MAC or UUID string that does not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseIdentError {
    kind: &'static str,
    input: String,
}

impl fmt::Display for ParseIdentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a {}: {:?}", self.kind, self.input)
    }
}

impl std::error::Error for ParseIdentError {}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes exactly `out.len()` bytes of hex from `digits`.
fn decode_hex(digits: &[u8], out: &mut [u8]) -> Option<()> {
    if digits.len() != out.len() * 2 {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, [hi, lo]) in out.iter_mut().zip(pairs) {
        *byte = (hex_val(*hi)? << 4) | hex_val(*lo)?;
    }
    Some(())
}

impl FromStr for Mac {
    type Err = ParseIdentError;

    /// Accepts `:` or `-` separators, either case.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseIdentError {
            kind: "MAC address",
            input: s.to_owned(),
        };
        let mut out = [0u8; 6];
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(err());
        }
        for (byte, part) in out.iter_mut().zip(parts) {
            let mut one = [0u8; 1];
            decode_hex(part.as_bytes(), &mut one).ok_or_else(err)?;
            *byte = one[0];
        }
        Ok(Mac(out))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [b0, b1, b2, b3, b4, b5] = self.0;
        write!(f, "{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Uuid {
    /// Converts the 16 bytes as SMBIOS 2.6+ and EDK2's option 97 store them, with the first
    /// three fields little-endian, to canonical order.
    pub fn from_smbios_bytes(raw: [u8; 16]) -> Uuid {
        let mut b = raw;
        b[0..4].reverse();
        b[4..6].reverse();
        b[6..8].reverse();
        Uuid(b)
    }

    /// Both readings of 16 wire bytes: SMBIOS mixed-endian and plain big-endian. Firmware
    /// differs, so identity checks match either; matching more machines only adds silence.
    pub fn wire_candidates(raw: [u8; 16]) -> [Uuid; 2] {
        [Uuid::from_smbios_bytes(raw), Uuid(raw)]
    }
}

impl FromStr for Uuid {
    type Err = ParseIdentError;

    /// Accepts the hyphenated 8-4-4-4-12 form, either case.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseIdentError {
            kind: "UUID",
            input: s.to_owned(),
        };
        let groups: Vec<&str> = s.split('-').collect();
        let lens = [8usize, 4, 4, 4, 12];
        if groups.len() != lens.len() || groups.iter().zip(lens).any(|(g, n)| g.len() != n) {
            return Err(err());
        }
        let digits: String = groups.concat();
        let mut out = [0u8; 16];
        decode_hex(digits.as_bytes(), &mut out).ok_or_else(err)?;
        Ok(Uuid(out))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
