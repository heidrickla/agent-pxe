//! Option codes and the readers for the options the server uses (RFC 2132, 3004, 4578, PXE 2.1).

use crate::codec::Options;

pub const VENDOR_SPECIFIC: u8 = 43;
pub const MESSAGE_TYPE: u8 = 53;
pub const SERVER_ID: u8 = 54;
pub const PARAMETER_REQUEST_LIST: u8 = 55;
pub const MAX_MESSAGE_SIZE: u8 = 57;
pub const VENDOR_CLASS: u8 = 60;
pub const TFTP_SERVER_NAME: u8 = 66;
pub const BOOTFILE_NAME: u8 = 67;
pub const USER_CLASS: u8 = 77;
pub const CLIENT_ARCH: u8 = 93;
pub const CLIENT_NDI: u8 = 94;
pub const CLIENT_MACHINE_ID: u8 = 97;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const ACK: u8 = 5;
pub const INFORM: u8 = 8;

/// PXE vendor sub-option 6, `PXE_DISCOVERY_CONTROL`.
pub const PXE_DISCOVERY_CONTROL: u8 = 6;
/// Discovery control bit 3: boot the file named in this offer, no discovery or menu.
pub const DISCOVERY_USE_BOOTFILE: u8 = 0x08;

/// The user class our loader sends if it ever runs its own DHCP (option 77).
pub const OUR_LOADER_USER_CLASS: &[u8] = b"agent-pxe";

/// The smallest maximum message size a client may state, an IP datagram (RFC 2132 9.10).
pub const MIN_MAX_MESSAGE_SIZE: usize = 576;
/// IPv4 and UDP header octets inside a stated maximum message size.
pub const IP_UDP_HEADERS: usize = 28;

/// The DHCP message type, if option 53 is one octet.
pub fn message_type(options: &Options) -> Option<u8> {
    match options.get(MESSAGE_TYPE)? {
        [t] => Some(*t),
        _ => None,
    }
}

/// The DHCP message size this client accepts, from option 57: never below 576 less the IP
/// and UDP headers; a value of the wrong length is ignored.
pub fn reply_limit(options: &Options) -> usize {
    let stated = match options.get(MAX_MESSAGE_SIZE) {
        Some(&[hi, lo]) => usize::from(u16::from_be_bytes([hi, lo])),
        _ => MIN_MAX_MESSAGE_SIZE,
    };
    stated.max(MIN_MAX_MESSAGE_SIZE) - IP_UDP_HEADERS
}

/// The first architecture in option 93 (RFC 4578 2.1), if it holds whole entries.
pub fn client_arch(options: &Options) -> Option<u16> {
    let value = options.get(CLIENT_ARCH)?;
    match value {
        [hi, lo, ..] if value.len() % 2 == 0 => Some(u16::from_be_bytes([*hi, *lo])),
        _ => None,
    }
}

/// The `Arch:` field of a `PXEClient:Arch:00007:UNDI:003016` vendor class.
pub fn vendor_class_arch(class: &[u8]) -> Option<u16> {
    let text = core::str::from_utf8(class).ok()?;
    let mut fields = text.split(':');
    fields.find(|f| *f == "Arch")?;
    let digits = fields.next()?;
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The 16 machine identifier octets of option 97 (type 0, RFC 4578 2.3).
pub fn machine_id(options: &Options) -> Option<[u8; 16]> {
    match options.get(CLIENT_MACHINE_ID)? {
        [0, id @ ..] => id.try_into().ok(),
        _ => None,
    }
}

/// Network interface identifier of option 94: type, major, minor (RFC 4578 2.2).
pub fn network_interface(options: &Options) -> Option<(u8, u8, u8)> {
    match options.get(CLIENT_NDI)? {
        [t, major, minor] => Some((*t, *major, *minor)),
        _ => None,
    }
}

/// Whether option 77 names our loader, raw or as an RFC 3004 instance list.
pub fn is_our_loader(options: &Options) -> bool {
    let Some(value) = options.get(USER_CLASS) else {
        return false;
    };
    if value == OUR_LOADER_USER_CLASS {
        return true;
    }
    let mut rest = value;
    while let Some((&len, tail)) = rest.split_first() {
        let Some(instance) = tail.get(..usize::from(len)) else {
            return false;
        };
        if instance == OUR_LOADER_USER_CLASS {
            return true;
        }
        rest = tail.get(usize::from(len)..).unwrap_or_default();
    }
    false
}

/// Splits option 43 into PXE sub-options; `None` when a length runs past the end.
pub fn pxe_suboptions(value: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some((&code, tail)) = rest.split_first() {
        match code {
            0 => rest = tail,
            255 => break,
            _ => {
                let (&len, tail) = tail.split_first()?;
                let len = usize::from(len);
                out.push((code, tail.get(..len)?.to_vec()));
                rest = tail.get(len..).unwrap_or_default();
            }
        }
    }
    Some(out)
}
