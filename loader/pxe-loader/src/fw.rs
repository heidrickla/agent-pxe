//! Firmware structures read from memory the firmware owns, parsed with every length checked
//! against the bytes actually present: device paths, `Boot####` load options, SMBIOS.

use alloc::string::String;
use alloc::vec::Vec;

/// The longest device path walked, in bytes.
pub const MAX_DEVICE_PATH: usize = 4096;

pub const DP_HARDWARE: u8 = 1;
pub const DP_MESSAGING: u8 = 3;
pub const DP_MEDIA: u8 = 4;
pub const DP_END: u8 = 0x7f;
pub const DP_END_ENTIRE: u8 = 0xff;
pub const DP_END_INSTANCE: u8 = 0x01;
pub const MSG_MAC: u8 = 11;
pub const MSG_IPV4: u8 = 12;
pub const MSG_IPV6: u8 = 13;
pub const MSG_URI: u8 = 24;
pub const MEDIA_FILE_PATH: u8 = 4;

/// One device path node: type, subtype and the bytes after the four-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node<'a> {
    pub typ: u8,
    pub sub: u8,
    pub data: &'a [u8],
}

/// The length of the device path at the start of `bytes`, end node included, or `None` when it
/// is not a valid path (UEFI 2.10 section 10.3.1): a node shorter than its 4-byte header or
/// running past `bytes`, an end node that is not exactly type 0x7F, subtype 0x01 or 0xFF and
/// length 4, an empty instance, or no end-entire node within `MAX_DEVICE_PATH`. Bytes after
/// the end-entire node are not read: `DevicePath::parse` and `path_list` refuse them.
fn path_len(bytes: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    let mut instance_start = 0usize;
    loop {
        let head = bytes.get(at..at.checked_add(4)?)?;
        let (typ, sub) = (*head.first()?, *head.get(1)?);
        let len = usize::from(u16::from_le_bytes([*head.get(2)?, *head.get(3)?]));
        if len < 4 {
            return None;
        }
        let end = at.checked_add(len)?;
        if end > bytes.len() || end > MAX_DEVICE_PATH {
            return None;
        }
        if typ == DP_END {
            if len != 4 || at == instance_start {
                return None;
            }
            match sub {
                DP_END_ENTIRE => return Some(end),
                DP_END_INSTANCE => instance_start = end,
                _ => return None,
            }
        }
        at = end;
    }
}

/// A device path made only by `DevicePath::parse`, so it is valid and consumes exactly the
/// bytes declared for it. The locality check, the instance walk and the load-option parse take
/// only this type (SPEC Local disk).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePath(Vec<u8>);

impl DevicePath {
    /// `bytes` as one device path, when they are a valid path whose end-entire node is their
    /// last byte: nothing after the end goes unchecked.
    pub fn parse(bytes: &[u8]) -> Option<DevicePath> {
        (path_len(bytes)? == bytes.len()).then(|| DevicePath(Vec::from(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A packed array of device paths, as a load option's `FilePathList` (section 3.1.3): whole
/// valid paths that together consume exactly `bytes`. `None` for anything else or for none.
pub fn path_list(bytes: &[u8]) -> Option<Vec<DevicePath>> {
    let mut rest = bytes;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (one, tail) = rest.split_at_checked(path_len(rest)?)?;
        out.push(DevicePath::parse(one)?);
        rest = tail;
    }
    (!out.is_empty()).then_some(out)
}

/// The nodes of one instance: from the start of `bytes` up to the first end node of either
/// kind, or the end of `bytes`. Stops at the first malformed node.
fn walk(bytes: &[u8]) -> impl Iterator<Item = Node<'_>> {
    let mut at = 0usize;
    core::iter::from_fn(move || {
        let head = bytes.get(at..at.checked_add(4)?)?;
        let (typ, sub) = (*head.first()?, *head.get(1)?);
        let len = usize::from(u16::from_le_bytes([*head.get(2)?, *head.get(3)?]));
        if len < 4 || typ == DP_END {
            return None;
        }
        let data = bytes.get(at + 4..at.checked_add(len)?)?;
        at += len;
        Some(Node { typ, sub, data })
    })
}

/// The instances of a device path (UEFI 2.10 section 10.3.1), each without its end node:
/// instances are separated by end-instance nodes and the path ends at the end-entire node.
pub fn instances(path: &DevicePath) -> impl Iterator<Item = &[u8]> {
    raw_instances(path.as_bytes())
}

/// `instances` over bytes `DevicePath::parse` has checked.
fn raw_instances(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut at = 0usize;
    let mut start = 0usize;
    let mut done = false;
    core::iter::from_fn(move || {
        while !done {
            let Some(&[typ, sub, l0, l1]) = at
                .checked_add(4)
                .and_then(|e| bytes.get(at..e))
                .and_then(|h| <&[u8; 4]>::try_from(h).ok())
            else {
                done = true;
                break;
            };
            let len = usize::from(u16::from_le_bytes([l0, l1]));
            let Some(end) = at
                .checked_add(len)
                .filter(|e| len >= 4 && *e <= bytes.len())
            else {
                done = true;
                break;
            };
            if typ == DP_END {
                let instance = bytes.get(start..at);
                done = sub != DP_END_INSTANCE;
                at = end;
                start = end;
                return instance;
            }
            at = end;
        }
        None
    })
}

/// Every node of every instance of a device path, end nodes left out.
pub fn nodes(path: &DevicePath) -> impl Iterator<Item = Node<'_>> {
    instances(path).flat_map(walk)
}

/// The nodes of a single-instance path, without its end node; `None` for a multi-instance path.
pub fn single_instance(path: &DevicePath) -> Option<&[u8]> {
    let mut all = instances(path);
    let first = all.next()?;
    all.next().is_none().then_some(first)
}

/// The device path nodes that make a path local (SPEC Local disk), as (type, subtype, name)
/// from UEFI 2.10 chapter 10. Anything else, an unknown or vendor node included, is not local.
pub const LOCAL_NODES: [(u8, u8, &str); 24] = [
    (1, 1, "PCI"),
    (1, 2, "PC card"),
    (1, 3, "memory-mapped"),
    (1, 5, "controller"),
    (2, 1, "ACPI"),
    (2, 2, "expanded ACPI"),
    (2, 3, "_ADR"),
    (2, 4, "NVDIMM"),
    (3, 1, "ATAPI"),
    (3, 2, "SCSI"),
    (3, 5, "USB"),
    (3, 15, "USB class"),
    (3, 16, "USB WWID"),
    (3, 17, "device logical unit"),
    (3, 18, "SATA"),
    (3, 22, "SAS Ex"),
    (3, 23, "NVMe namespace"),
    (3, 25, "UFS"),
    (3, 26, "SD"),
    (3, 29, "eMMC"),
    (3, 32, "NVDIMM namespace"),
    (4, 1, "hard drive"),
    (4, 2, "CD-ROM"),
    (4, 4, "file path"),
];

/// Whether a node is on the allowlist.
fn local_node(typ: u8, sub: u8) -> bool {
    LOCAL_NODES.iter().any(|&(t, s, _)| t == typ && s == sub)
}

/// Why a path is not a local option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotLocal {
    /// No instance to boot.
    Malformed,
    /// A node off the allowlist, by type and subtype.
    Node(u8, u8),
}

impl core::fmt::Display for NotLocal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NotLocal::Malformed => f.write_str("no device path to boot"),
            NotLocal::Node(t, s) => write!(f, "not local: node type {t} subtype {s}"),
        }
    }
}

/// Whether every node of every instance is on the allowlist.
pub fn local(path: &DevicePath) -> Result<(), NotLocal> {
    match nodes(path).find(|n| !local_node(n.typ, n.sub)) {
        Some(n) => Err(NotLocal::Node(n.typ, n.sub)),
        None => Ok(()),
    }
}

/// The path a local-disk boot hands to `LoadImage` for a `Boot####` option's `FilePathList`:
/// the first path's first instance with an end node, when every path in the list is local.
pub fn local_instance(paths: &[DevicePath]) -> Result<DevicePath, NotLocal> {
    for p in paths {
        local(p)?;
    }
    let first = paths
        .first()
        .and_then(|p| instances(p).next())
        .ok_or(NotLocal::Malformed)?;
    let mut v = Vec::from(first);
    v.extend(end_node());
    DevicePath::parse(&v).ok_or(NotLocal::Malformed)
}

/// Whether the path ends in a file path node, so `LoadImage` can open it as it is.
pub fn has_file_node(path: &DevicePath) -> bool {
    nodes(path).any(|n| n.typ == DP_MEDIA && n.sub == MEDIA_FILE_PATH)
}

/// Whether single-instance `path` begins with every node of single-instance `prefix`.
pub fn starts_with(path: &DevicePath, prefix: &DevicePath) -> bool {
    match (single_instance(path), single_instance(prefix)) {
        (Some(path), Some(prefix)) => !prefix.is_empty() && path.starts_with(prefix),
        _ => false,
    }
}

/// The URI of an HTTP boot device path.
pub fn uri(path: &DevicePath) -> Option<&str> {
    let n = nodes(path).find(|n| n.typ == DP_MESSAGING && n.sub == MSG_URI)?;
    core::str::from_utf8(n.data).ok()
}

/// The addresses an IPv4 device path node carries (UEFI 2.10 section 10.3.4.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Node {
    pub local: [u8; 4],
    pub remote: [u8; 4],
    /// Absent in nodes older than UEFI 2.4.
    pub subnet: Option<[u8; 4]>,
}

pub fn ipv4(path: &DevicePath) -> Option<Ipv4Node> {
    let n = nodes(path).find(|n| n.typ == DP_MESSAGING && n.sub == MSG_IPV4)?;
    Some(Ipv4Node {
        local: n.data.get(0..4)?.try_into().ok()?,
        remote: n.data.get(4..8)?.try_into().ok()?,
        subnet: n.data.get(19..23).and_then(|m| m.try_into().ok()),
    })
}

/// A device path node: header and data.
pub fn node(typ: u8, sub: u8, data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(data.len().checked_add(4)?).ok()?;
    let mut v = Vec::with_capacity(usize::from(len));
    v.extend([typ, sub]);
    v.extend(len.to_le_bytes());
    v.extend(data);
    Some(v)
}

pub fn end_node() -> [u8; 4] {
    [DP_END, DP_END_ENTIRE, 4, 0]
}

/// Single-instance `prefix` without its end, the extra nodes, and an end node; `None` when
/// `prefix` has more than one instance or the result is not a valid path.
pub fn append(prefix: &DevicePath, extra: &[u8]) -> Option<DevicePath> {
    let mut v = Vec::from(single_instance(prefix)?);
    v.extend(extra);
    v.extend(end_node());
    DevicePath::parse(&v)
}

/// A file path node naming `path`, UCS-2 with its NUL.
pub fn file_node(path: &str) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    for u in path.encode_utf16().chain([0]) {
        data.extend(u.to_le_bytes());
    }
    node(DP_MEDIA, MEDIA_FILE_PATH, &data)
}

/// The removable-media path firmware tries on a whole device (UEFI 2.10 section 3.5.1.1).
pub const REMOVABLE_PATH: &str = "\\EFI\\BOOT\\BOOTX64.EFI";

pub const LOAD_OPTION_ACTIVE: u32 = 0x1;
pub const LOAD_OPTION_HIDDEN: u32 = 0x8;

/// A `Boot####` variable (UEFI 2.10 section 3.1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadOption {
    pub attributes: u32,
    pub description: String,
    /// `FilePathList`: every path valid, together exactly `FilePathListLength` bytes.
    pub paths: Vec<DevicePath>,
}

impl LoadOption {
    /// An option the boot walk may start: active and not hidden.
    pub fn bootable(&self) -> bool {
        self.attributes & LOAD_OPTION_ACTIVE != 0 && self.attributes & LOAD_OPTION_HIDDEN == 0
    }
}

pub fn load_option(bytes: &[u8]) -> Option<LoadOption> {
    let attributes = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?);
    let fp_len = usize::from(u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?));
    let mut at = 6usize;
    let mut units = Vec::new();
    loop {
        let pair = bytes.get(at..at + 2)?;
        at += 2;
        let u = u16::from_le_bytes([*pair.first()?, *pair.get(1)?]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let paths = path_list(bytes.get(at..at.checked_add(fp_len)?)?)?;
    Some(LoadOption {
        attributes,
        description: String::from_utf16_lossy(&units),
        paths,
    })
}

/// `BootOrder`: little-endian `u16` option numbers.
pub fn boot_order(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// UCS-2 with a terminating NUL, for firmware strings.
pub fn ucs2(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The SMBIOS system identity (type 1) the menu request carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemIdentity {
    /// RFC 4122 text, lowercase; `None` when the table holds all zeros or all ones.
    pub uuid: Option<String>,
    pub serial: Option<String>,
}

/// Which SMBIOS entry point (DMTF DSP0134 3.7.0 section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmbiosEntry {
    /// The 64-bit entry point, `_SM3_` (Table 2).
    V3,
    /// The 32-bit entry point, `_SM_` (Table 1).
    V2,
}

/// Where an entry point says the structure table is, and how far it may be read: the
/// table's length for SMBIOS 2.1, its maximum size for SMBIOS 3 (the table may be shorter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmbiosTable {
    pub address: u64,
    pub bound: usize,
}

/// The most of a structure table the loader walks.
pub const MAX_SMBIOS_TABLE: usize = 1 << 20;

/// Reads an entry point through `read` (offset to byte), never past its own validated length:
/// the anchor first, then the length field, which must be the version's defined length (18h
/// for SMBIOS 3, 1Fh for SMBIOS 2.1: the 1Eh version 2.1 of the specification misstated is
/// refused, since its intermediate checksum covers a byte outside that length), then exactly
/// that many bytes, which must sum to 0. SMBIOS 3 needs entry point revision 01h or later; SMBIOS 2.1
/// needs `_DMI_` at 10h with the 0Fh bytes from there summing to 0.
pub fn smbios_entry(which: SmbiosEntry, mut read: impl FnMut(usize) -> u8) -> Option<SmbiosTable> {
    let (anchor, len_at): (&[u8], usize) = match which {
        SmbiosEntry::V3 => (b"_SM3_", 6),
        SmbiosEntry::V2 => (b"_SM_", 5),
    };
    for (i, &a) in anchor.iter().enumerate() {
        if read(i) != a {
            return None;
        }
    }
    let len = usize::from(read(len_at));
    let defined = match which {
        SmbiosEntry::V3 => len == 0x18,
        SmbiosEntry::V2 => len == 0x1f,
    };
    if !defined {
        return None;
    }
    let ep: Vec<u8> = (0..len).map(&mut read).collect();
    if ep.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
        return None;
    }
    let le = |at: usize, n: usize| -> Option<u64> {
        let b = ep.get(at..at + n)?;
        Some(
            b.iter()
                .rev()
                .fold(0u64, |acc, &x| (acc << 8) | u64::from(x)),
        )
    };
    let (address, bound) = match which {
        SmbiosEntry::V3 => {
            if *ep.get(0x0a)? < 1 {
                return None;
            }
            (le(0x10, 8)?, le(0x0c, 4)?)
        }
        SmbiosEntry::V2 => {
            let ieps = ep.get(0x10..0x1f)?;
            if !ieps.starts_with(b"_DMI_") || ieps.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0
            {
                return None;
            }
            (le(0x18, 4)?, le(0x16, 2)?)
        }
    };
    let bound = usize::try_from(bound).ok()?.min(MAX_SMBIOS_TABLE);
    (address != 0 && bound != 0).then_some(SmbiosTable { address, bound })
}

/// Walks a structure table through `read` (offset to byte), never past `bound` and never past
/// the end-of-table structure: each structure is a 4-byte header whose length is at least 4,
/// its formatted area, and its string set up to the double NUL (section 6.1). Returns the bytes
/// walked; `None` when a structure is malformed or runs past `bound`.
pub fn smbios_walk(bound: usize, mut read: impl FnMut(usize) -> u8) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut take = |out: &mut Vec<u8>, at: usize| -> Option<u8> {
        (at < bound).then(|| {
            let b = read(at);
            out.push(b);
            b
        })
    };
    let mut at = 0usize;
    while at < bound {
        let typ = take(&mut out, at)?;
        let len = usize::from(take(&mut out, at + 1)?);
        if len < 4 {
            return None;
        }
        for i in at + 2..at + len {
            take(&mut out, i)?;
        }
        // The string set ends at the first double NUL after the formatted area.
        let mut i = at + len;
        let mut previous = take(&mut out, i)?;
        loop {
            i += 1;
            let b = take(&mut out, i)?;
            if previous == 0 && b == 0 {
                break;
            }
            previous = b;
        }
        at = i + 1;
        if typ == 127 {
            break;
        }
    }
    Some(out)
}

/// Walks an SMBIOS structure table (DMTF DSP0134) for the type 1 structure.
pub fn system_identity(table: &[u8]) -> Option<SystemIdentity> {
    let mut at = 0usize;
    while let Some(head) = table.get(at..at + 4) {
        let (typ, len) = (*head.first()?, usize::from(*head.get(1)?));
        if len < 4 {
            return None;
        }
        let formatted = table.get(at..at.checked_add(len)?)?;
        let strings_start = at + len;
        let strings_end = table
            .get(strings_start..)?
            .windows(2)
            .position(|w| w == [0, 0])?
            + strings_start;
        let strings = table.get(strings_start..strings_end)?;
        if typ == 1 {
            return Some(identity(formatted, strings));
        }
        if typ == 127 {
            return None;
        }
        at = strings_end + 2;
    }
    None
}

fn identity(formatted: &[u8], strings: &[u8]) -> SystemIdentity {
    let serial = formatted
        .get(7)
        .and_then(|&n| smbios_string(strings, n))
        .filter(|s| !s.is_empty());
    let uuid = formatted
        .get(8..24)
        .and_then(|u| <[u8; 16]>::try_from(u).ok())
        .filter(|u| u.iter().any(|&b| b != 0) && u.iter().any(|&b| b != 0xff))
        .map(|u| format_uuid(&u));
    SystemIdentity { uuid, serial }
}

/// String `n` (1-based) of a structure's string set, printable ASCII kept and trimmed.
fn smbios_string(strings: &[u8], n: u8) -> Option<String> {
    let index = usize::from(n).checked_sub(1)?;
    let raw = strings.split(|&b| b == 0).nth(index)?;
    let s: String = raw
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .map(|&b| char::from(b))
        .collect();
    Some(String::from(s.trim()))
}

/// SMBIOS 2.6 and later store the first three UUID fields little-endian.
pub fn format_uuid(u: &[u8; 16]) -> String {
    use core::fmt::Write;
    let order = [3usize, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut s = String::with_capacity(36);
    for (i, &k) in order.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{:02x}", u.get(k).copied().unwrap_or(0));
    }
    s
}

/// `siaddr` of a BOOTP/DHCP packet (RFC 2131 section 2), as the PXE mode stores it.
pub fn siaddr(packet: &[u8]) -> Option<[u8; 4]> {
    let a: [u8; 4] = packet.get(20..24)?.try_into().ok()?;
    (a != [0; 4]).then_some(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn dp(bytes: &[u8]) -> DevicePath {
        DevicePath::parse(bytes).unwrap()
    }

    fn pci_mac_path() -> Vec<u8> {
        let mut p = node(2, 1, &[0x41, 0xd0, 0x0a, 0x03, 0, 0, 0, 0]).unwrap();
        p.extend(node(DP_HARDWARE, 1, &[0, 3]).unwrap());
        let mut mac = [0u8; 33];
        mac[..6].copy_from_slice(&[0x52, 0x54, 0, 0xe2, 0xe0, 1]);
        mac[32] = 1;
        p.extend(node(DP_MESSAGING, MSG_MAC, &mac).unwrap());
        p.extend(end_node());
        p
    }

    #[test]
    fn walks_and_classifies() {
        let raw = pci_mac_path();
        assert_eq!(path_len(&raw), Some(raw.len()));
        let p = dp(&raw);
        assert_eq!(nodes(&p).count(), 3);
        assert_eq!(local(&p), Err(NotLocal::Node(DP_MESSAGING, MSG_MAC)));
        assert!(!has_file_node(&p));
        assert!(local_instance(core::slice::from_ref(&p)).is_err());
        let mut pci = raw[..12 + 6].to_vec();
        pci.extend(end_node());
        let pci = dp(&pci);
        let file = append(&pci, &file_node(REMOVABLE_PATH).unwrap()).unwrap();
        assert!(has_file_node(&file));
        assert_eq!(local(&file), Ok(()));
        assert!(starts_with(&file, &pci));
        assert_eq!(
            local_instance(core::slice::from_ref(&file)),
            Ok(file.clone())
        );
    }

    /// A path with an end-instance node: every helper sees the later instance.
    #[test]
    fn later_instances_are_seen() {
        let net = pci_mac_path();
        let mut disk = node(2, 1, &[0x41, 0xd0, 0x0a, 0x03, 0, 0, 0, 0]).unwrap();
        disk.extend(node(DP_MEDIA, MEDIA_FILE_PATH, &[0x41, 0, 0, 0]).unwrap());
        let mut mixed = disk.clone();
        mixed.extend([DP_END, DP_END_INSTANCE, 4, 0]);
        mixed.extend(&net);
        assert_eq!(path_len(&mixed), Some(mixed.len()));
        let mixed = dp(&mixed);
        assert_eq!(instances(&mixed).count(), 2);
        assert_eq!(nodes(&mixed).count(), 5);
        assert!(local(&mixed).is_err());
        assert!(local_instance(core::slice::from_ref(&mixed)).is_err());
        assert_eq!(single_instance(&mixed), None);
        assert_eq!(append(&mixed, &[]), None);
        assert!(!starts_with(&mixed, &dp(&net)));
        let mut two_local = disk.clone();
        two_local.extend([DP_END, DP_END_INSTANCE, 4, 0]);
        two_local.extend(&disk);
        two_local.extend(end_node());
        let mut first = disk.clone();
        first.extend(end_node());
        assert_eq!(local_instance(&[dp(&two_local)]), Ok(dp(&first)));
        let mut uri_later = disk.clone();
        uri_later.extend([DP_END, DP_END_INSTANCE, 4, 0]);
        uri_later.extend(node(DP_MESSAGING, MSG_URI, b"http://x/").unwrap());
        uri_later.extend(end_node());
        assert_eq!(uri(&dp(&uri_later)), Some("http://x/"));
    }

    #[test]
    fn malformed_paths_are_refused() {
        let p = pci_mac_path();
        assert_eq!(path_len(&p[..p.len() - 1]), None);
        let mut short = p.clone();
        short[2] = 2;
        assert_eq!(path_len(&short), None);
        let mut long = p.clone();
        long[2] = 0xff;
        long[3] = 0xff;
        assert_eq!(path_len(&long), None);
        assert_eq!(path_len(&[]), None);
        let mut endless = Vec::new();
        while endless.len() <= MAX_DEVICE_PATH {
            endless.extend(node(1, 1, &[0; 60]).unwrap());
        }
        endless.extend(end_node());
        assert_eq!(path_len(&endless), None);
        assert_eq!(DevicePath::parse(&p[..p.len() - 1]), None);
        assert_eq!(DevicePath::parse(&end_node()), None);
        assert_eq!(local_instance(&[]), Err(NotLocal::Malformed));
    }

    fn disk() -> Vec<u8> {
        let mut p = node(2, 1, &[0x41, 0xd0, 0x0a, 0x03, 0, 0, 0, 0]).unwrap();
        p.extend(node(DP_HARDWARE, 1, &[0, 4]).unwrap());
        p.extend(node(DP_MESSAGING, 18, &[0; 6]).unwrap());
        p.extend(node(DP_MEDIA, 1, &[0; 38]).unwrap());
        p
    }

    /// End nodes are exactly 0x7F with subtype 0x01 or 0xFF and length 4; an empty instance or
    /// any other end node makes the whole path invalid, so no instance hides behind one.
    #[test]
    fn end_nodes_are_strict() {
        let mut good = disk();
        good.extend(end_node());
        assert_eq!(local(&dp(&good)), Ok(()));
        for bad_end in [
            [DP_END, 0x02, 4, 0],
            [DP_END, DP_END_ENTIRE, 8, 0],
            [DP_END, DP_END_INSTANCE, 5, 0],
        ] {
            let mut p = disk();
            p.extend(bad_end);
            if bad_end[2] > 4 {
                p.extend([0; 4]);
            }
            // A network instance behind the invalid end node is never reached.
            p.extend(pci_mac_path());
            assert_eq!(path_len(&p), None, "{bad_end:?}");
            assert_eq!(DevicePath::parse(&p), None, "{bad_end:?}");
            assert_eq!(path_list(&p), None, "{bad_end:?}");
        }
        // An empty instance, and a path of only an end node.
        let mut empty = disk();
        empty.extend([DP_END, DP_END_INSTANCE, 4, 0, DP_END, DP_END_ENTIRE, 4, 0]);
        assert_eq!(path_len(&empty), None);
        assert_eq!(path_len(&end_node()), None);
        // A path with no end-entire node.
        let mut open = disk();
        open.extend([DP_END, DP_END_INSTANCE, 4, 0]);
        assert_eq!(path_len(&open), None);
    }

    /// Every node chapter 10 defines, classified: the allowlist is exactly the local ones.
    #[test]
    fn locality_is_an_allowlist_over_every_defined_node() {
        // (type, subtype, local) for every node UEFI 2.10 chapter 10 defines.
        let defined: [(u8, u8, bool); 54] = [
            (1, 1, true),   // PCI
            (1, 2, true),   // PC card
            (1, 3, true),   // memory-mapped
            (1, 4, false),  // vendor
            (1, 5, true),   // controller
            (1, 6, false),  // BMC
            (2, 1, true),   // ACPI
            (2, 2, true),   // expanded ACPI
            (2, 3, true),   // _ADR
            (2, 4, true),   // NVDIMM
            (3, 1, true),   // ATAPI
            (3, 2, true),   // SCSI
            (3, 3, false),  // Fibre Channel
            (3, 4, false),  // 1394
            (3, 5, true),   // USB
            (3, 6, false),  // I2O
            (3, 9, false),  // InfiniBand
            (3, 10, false), // vendor (SAS, UART flow control and others)
            (3, 11, false), // MAC
            (3, 12, false), // IPv4
            (3, 13, false), // IPv6
            (3, 14, false), // UART
            (3, 15, true),  // USB class
            (3, 16, true),  // USB WWID
            (3, 17, true),  // device logical unit
            (3, 18, true),  // SATA
            (3, 19, false), // iSCSI
            (3, 20, false), // VLAN
            (3, 21, false), // Fibre Channel Ex
            (3, 22, true),  // SAS Ex
            (3, 23, true),  // NVMe namespace
            (3, 24, false), // URI
            (3, 25, true),  // UFS
            (3, 26, true),  // SD
            (3, 27, false), // Bluetooth
            (3, 28, false), // Wi-Fi
            (3, 29, true),  // eMMC
            (3, 30, false), // Bluetooth LE
            (3, 31, false), // DNS
            (3, 32, true),  // NVDIMM namespace
            (3, 33, false), // REST service
            (3, 34, false), // NVMe-oF namespace
            (4, 1, true),   // hard drive
            (4, 2, true),   // CD-ROM
            (4, 3, false),  // vendor
            (4, 4, true),   // file path
            (4, 5, false),  // media protocol
            (4, 6, false),  // PIWG firmware file
            (4, 7, false),  // PIWG firmware volume
            (4, 8, false),  // relative offset range
            (4, 9, false),  // RAM disk
            (5, 1, false),  // BIOS boot specification
            (3, 7, false),  // not defined
            (3, 8, false),  // not defined
        ];
        for (t, s, want) in defined {
            assert_eq!(local_node(t, s), want, "({t}, {s})");
            let mut p = node(2, 1, &[0x41, 0xd0, 0x0a, 0x03, 0, 0, 0, 0]).unwrap();
            p.extend(node(t, s, &[0; 8]).unwrap());
            p.extend(end_node());
            assert_eq!(local(&dp(&p)).is_ok(), want, "({t}, {s}) in a path");
        }
        // The table holds no pair the chapter does not define as local.
        for (t, s, name) in LOCAL_NODES {
            assert!(defined.contains(&(t, s, true)), "{name}");
        }
        assert_eq!(defined.iter().filter(|d| d.2).count(), LOCAL_NODES.len());
        // Unknown types and subtypes are not local.
        for (t, s) in [(1, 7), (2, 5), (3, 35), (4, 10), (6, 1), (0x7e, 1)] {
            assert!(!local_node(t, s), "({t}, {s})");
        }
        // iSCSI and Wi-Fi paths, the review's instances, are refused by node.
        for sub in [19u8, 28] {
            let mut p = disk();
            p.truncate(p.len() - 42);
            p.extend(node(DP_MESSAGING, sub, &[0; 8]).unwrap());
            p.extend(end_node());
            assert_eq!(local(&dp(&p)), Err(NotLocal::Node(DP_MESSAGING, sub)));
        }
    }

    #[test]
    fn uri_and_ipv4_nodes() {
        let mut p = node(
            DP_MESSAGING,
            MSG_IPV4,
            &[
                10, 0, 2, 15, 10, 0, 2, 2, 0, 0, 0, 0, 6, 0, 1, 0, 0, 0, 0, 255, 255, 255, 0,
            ],
        )
        .unwrap();
        p.extend(
            node(
                DP_MESSAGING,
                MSG_URI,
                b"http://10.0.2.2/fs/x64/pxe-loader.efi",
            )
            .unwrap(),
        );
        p.extend(end_node());
        let p = dp(&p);
        assert_eq!(uri(&p), Some("http://10.0.2.2/fs/x64/pxe-loader.efi"));
        assert_eq!(
            ipv4(&p),
            Some(Ipv4Node {
                local: [10, 0, 2, 15],
                remote: [10, 0, 2, 2],
                subnet: Some([255, 255, 255, 0])
            })
        );
    }

    #[test]
    fn load_options_parse_and_bound() {
        let path = pci_mac_path();
        let mut b = Vec::new();
        b.extend(1u32.to_le_bytes());
        b.extend(u16::try_from(path.len()).unwrap().to_le_bytes());
        for u in ucs2("UEFI PXEv4") {
            b.extend(u.to_le_bytes());
        }
        b.extend(&path);
        b.extend(b"optional");
        let o = load_option(&b).unwrap();
        assert_eq!(o.description, "UEFI PXEv4");
        assert_eq!(o.paths, [dp(&path)]);
        assert!(o.bootable());
        for cut in 0..b.len() - 8 {
            assert!(load_option(&b[..cut]).is_none(), "cut {cut}");
        }
        let mut hidden = b.clone();
        hidden[0] = 9;
        assert!(!load_option(&hidden).unwrap().bootable());
        assert_eq!(boot_order(&[1, 0, 3, 0, 9]), [1, 3]);
    }

    fn option_with(file_path_list: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(1u32.to_le_bytes());
        b.extend(u16::try_from(file_path_list.len()).unwrap().to_le_bytes());
        for u in ucs2("disk") {
            b.extend(u.to_le_bytes());
        }
        b.extend(file_path_list);
        b
    }

    /// A path is valid only when it consumes exactly the bytes declared for it: a local
    /// instance, end-entire, then a network node inside `FilePathListLength` is no option.
    #[test]
    fn a_path_consumes_exactly_its_declared_bytes() {
        let mut local_path = disk();
        local_path.extend(end_node());
        let net_node = node(DP_MESSAGING, MSG_MAC, &[0; 33]).unwrap();
        let mut trailing = local_path.clone();
        trailing.extend(&net_node);
        // The prefix parses; the declared slice does not.
        assert_eq!(path_len(&trailing), Some(local_path.len()));
        assert_eq!(DevicePath::parse(&trailing), None);
        assert_eq!(path_list(&trailing), None);
        assert_eq!(load_option(&option_with(&trailing)), None);
        // Stray bytes that are not even a node, after the end.
        let mut stray = local_path.clone();
        stray.extend([1, 2]);
        assert_eq!(load_option(&option_with(&stray)), None);
        // A further whole path is read and must be local too.
        let mut two = local_path.clone();
        two.extend(pci_mac_path());
        let o = load_option(&option_with(&two)).unwrap();
        assert_eq!(o.paths.len(), 2);
        assert_eq!(
            local_instance(&o.paths),
            Err(NotLocal::Node(DP_MESSAGING, MSG_MAC))
        );
        // The local path alone is the option, booted by its first instance.
        let o = load_option(&option_with(&local_path)).unwrap();
        assert_eq!(local_instance(&o.paths), Ok(dp(&local_path)));
    }

    fn smbios_table() -> Vec<u8> {
        let mut t = Vec::new();
        // Type 0, then type 1 with serial as string 2 and a UUID.
        t.extend([0u8, 4, 0, 0]);
        t.extend(b"Vendor\0\0");
        let mut s1 = [0u8; 27];
        s1[0] = 1;
        s1[1] = 27;
        s1[4] = 1;
        s1[7] = 2;
        s1[8..24].copy_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        t.extend(s1);
        t.extend(b"Maker\0 SN-42 \0\0");
        t.extend([127u8, 4, 0, 0, 0, 0]);
        t
    }

    fn with_checksum(mut ep: Vec<u8>, at: usize, over: core::ops::Range<usize>) -> Vec<u8> {
        let sum = ep[over].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        ep[at] = ep[at].wrapping_sub(sum);
        ep
    }

    fn entry_v3(address: u64, max: u32) -> Vec<u8> {
        let mut ep = vec![0u8; 0x18];
        ep[..5].copy_from_slice(b"_SM3_");
        ep[6] = 0x18;
        ep[7] = 3;
        ep[0x0a] = 1;
        ep[0x0c..0x10].copy_from_slice(&max.to_le_bytes());
        ep[0x10..0x18].copy_from_slice(&address.to_le_bytes());
        with_checksum(ep, 5, 0..0x18)
    }

    fn entry_v2(address: u32, len: u16, ep_len: u8) -> Vec<u8> {
        let mut ep = vec![0u8; usize::from(ep_len)];
        ep[..4].copy_from_slice(b"_SM_");
        ep[5] = ep_len;
        ep[6] = 2;
        ep[7] = 8;
        ep[0x10..0x15].copy_from_slice(b"_DMI_");
        ep[0x16..0x18].copy_from_slice(&len.to_le_bytes());
        ep[0x18..0x1c].copy_from_slice(&address.to_le_bytes());
        let ep = with_checksum(ep, 0x15, 0x10..0x1f);
        with_checksum(ep, 4, 0..usize::from(ep_len))
    }

    /// Reads `bytes` by offset like firmware memory that ends where they end: a read past them
    /// panics, so a passing test read nothing outside the structure.
    fn memory(bytes: &[u8]) -> impl FnMut(usize) -> u8 + '_ {
        |i| bytes[i]
    }

    /// An entry point is read only inside its own validated length (DSP0134 3.7.0 Tables 1, 2):
    /// a 24-byte SMBIOS 3 entry point at the end of memory reads no byte past it.
    #[test]
    fn smbios_entry_points_are_read_within_their_length() {
        let v3 = entry_v3(0x1000, 0x8000);
        assert_eq!(
            smbios_entry(SmbiosEntry::V3, memory(&v3)),
            Some(SmbiosTable {
                address: 0x1000,
                bound: 0x8000
            })
        );
        // A length other than 18h: nothing past the length byte is read.
        let mut long = v3.clone();
        long[6] = 0x20;
        assert_eq!(smbios_entry(SmbiosEntry::V3, memory(&long[..7])), None);
        // A wrong anchor stops at its first byte.
        assert_eq!(smbios_entry(SmbiosEntry::V3, memory(b"_SM_")), None);
        assert_eq!(smbios_entry(SmbiosEntry::V2, memory(b"_SM3")), None);
        // A bad checksum, and an entry point revision of 00h.
        let mut bad = v3.clone();
        bad[0x10] ^= 1;
        assert_eq!(smbios_entry(SmbiosEntry::V3, memory(&bad)), None);
        let mut rev0 = v3.clone();
        rev0[0x0a] = 0;
        let rev0 = with_checksum(rev0, 5, 0..0x18);
        assert_eq!(smbios_entry(SmbiosEntry::V3, memory(&rev0)), None);
        // A table maximum over the loader's bound is cut to it.
        let big = entry_v3(0x1000, u32::MAX);
        assert_eq!(
            smbios_entry(SmbiosEntry::V3, memory(&big)).map(|t| t.bound),
            Some(MAX_SMBIOS_TABLE)
        );
        // SMBIOS 2.1 with length 1Fh; the misstated 1Eh is refused at its length byte.
        let v2 = entry_v2(0xe0000, 0x300, 0x1f);
        assert_eq!(
            smbios_entry(SmbiosEntry::V2, memory(&v2)),
            Some(SmbiosTable {
                address: 0xe0000,
                bound: 0x300
            })
        );
        let mut misstated = v2.clone();
        misstated[5] = 0x1e;
        assert_eq!(smbios_entry(SmbiosEntry::V2, memory(&misstated[..6])), None);
        let mut no_dmi = entry_v2(0xe0000, 0x300, 0x1f);
        no_dmi[0x11] = b'X';
        let no_dmi = with_checksum(no_dmi, 4, 0..0x1f);
        assert_eq!(smbios_entry(SmbiosEntry::V2, memory(&no_dmi)), None);
        let mut short = entry_v2(0xe0000, 0x300, 0x1f);
        short[5] = 0x18;
        assert_eq!(smbios_entry(SmbiosEntry::V2, memory(&short[..6])), None);
        // A zero address or a zero length names no table.
        assert_eq!(
            smbios_entry(SmbiosEntry::V3, memory(&entry_v3(0, 64))),
            None
        );
        assert_eq!(
            smbios_entry(SmbiosEntry::V2, memory(&entry_v2(1, 0, 0x1f))),
            None
        );
    }

    /// The table is walked structure by structure and stops at the end-of-table structure,
    /// though the SMBIOS 3 maximum says more may be read: nothing after it is touched.
    #[test]
    fn smbios_tables_are_walked_to_their_end() {
        let t = smbios_table();
        let walked = smbios_walk(0x8000, memory(&t)).unwrap();
        assert_eq!(walked, t);
        assert_eq!(
            system_identity(&walked).unwrap().serial.as_deref(),
            Some("SN-42")
        );
        // An exact SMBIOS 2.1 length ends the walk with no end-of-table structure.
        let without_end = &t[..t.len() - 6];
        assert_eq!(
            smbios_walk(without_end.len(), memory(without_end)).as_deref(),
            Some(without_end)
        );
        // A structure running past the bound, a header length under 4, and a string set with
        // no double NUL inside the bound are refused, still reading nothing past the bound.
        assert_eq!(smbios_walk(t.len() - 3, memory(&t[..t.len() - 3])), None);
        let mut tiny = t.clone();
        tiny[1] = 3;
        assert_eq!(smbios_walk(tiny.len(), memory(&tiny)), None);
        let open = [1u8, 4, 0, 0, b'a', 0, b'b'];
        assert_eq!(smbios_walk(open.len(), memory(&open)), None);
        // A structure with no strings ends at its two NULs.
        let bare = [2u8, 4, 0, 0, 0, 0, 127, 4, 0, 0, 0, 0];
        assert_eq!(smbios_walk(64, memory(&bare)).as_deref(), Some(&bare[..]));
    }

    #[test]
    fn smbios_identity() {
        let t = smbios_table();
        let id = system_identity(&t).unwrap();
        assert_eq!(id.serial.as_deref(), Some("SN-42"));
        assert_eq!(
            id.uuid.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        for cut in 0..t.len() {
            let _ = system_identity(&t[..cut]);
        }
        let mut zero = t.clone();
        zero[20..36].fill(0);
        assert_eq!(system_identity(&zero).unwrap().uuid, None);
        let mut bad_len = t.clone();
        bad_len[13] = 2;
        assert_eq!(system_identity(&bad_len), None);
    }

    #[test]
    fn siaddr_reads_offset_20() {
        let mut p = [0u8; 300];
        assert_eq!(siaddr(&p), None);
        p[20..24].copy_from_slice(&[10, 0, 2, 2]);
        assert_eq!(siaddr(&p), Some([10, 0, 2, 2]));
        assert_eq!(siaddr(&p[..23]), None);
    }

    /// Arbitrary bytes never panic the parsers.
    #[test]
    fn noise_never_panics() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for len in 0..600usize {
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x.to_le_bytes()[0]
                })
                .collect();
            let _ = path_len(&bytes);
            let _ = load_option(&bytes);
            let _ = system_identity(&bytes);
            let _ = path_list(&bytes).map(|l| local_instance(&l));
            if let Some(p) = DevicePath::parse(&bytes) {
                let _ = nodes(&p).count();
                let _ = local(&p);
                let _ = instances(&p).count();
            }
        }
    }
}
