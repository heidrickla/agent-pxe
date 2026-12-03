//! Hand-built request bytes, written field by field without the crate's builder.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    unreachable_pub
)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use pxe_dhcp::Arrival;
use pxe_model::{BootArch, FirstStage, Mac, Policy, PolicySnapshot, ProtectedList, StageFile};

pub const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01];
pub const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// SMBIOS-order UUID octets as EDK2 puts them in option 97.
pub const UUID_WIRE: [u8; 16] = [
    0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
pub const UUID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff";

#[derive(Clone)]
pub struct Raw {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: [u8; 4],
    pub giaddr: [u8; 4],
    pub chaddr: [u8; 6],
    pub sname: [u8; 64],
    pub file: [u8; 128],
    pub opts: Vec<u8>,
}

impl Raw {
    pub fn request() -> Raw {
        Raw {
            op: 1,
            htype: 1,
            hlen: 6,
            xid: 0x1234_5678,
            flags: 0x8000,
            ciaddr: [0; 4],
            giaddr: [0; 4],
            chaddr: MAC,
            sname: [0; 64],
            file: [0; 128],
            opts: Vec::new(),
        }
    }

    pub fn opt(mut self, code: u8, value: &[u8]) -> Raw {
        self.opts.push(code);
        self.opts.push(u8::try_from(value.len()).unwrap());
        self.opts.extend_from_slice(value);
        self
    }

    pub fn end(mut self) -> Raw {
        self.opts.push(255);
        self
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![self.op, self.htype, self.hlen, 0];
        b.extend_from_slice(&self.xid.to_be_bytes());
        b.extend_from_slice(&[0, 4]); // secs
        b.extend_from_slice(&self.flags.to_be_bytes());
        b.extend_from_slice(&self.ciaddr);
        b.extend_from_slice(&[0; 4]); // yiaddr
        b.extend_from_slice(&[0; 4]); // siaddr
        b.extend_from_slice(&self.giaddr);
        b.extend_from_slice(&self.chaddr);
        b.extend_from_slice(&[0; 10]);
        b.extend_from_slice(&self.sname);
        b.extend_from_slice(&self.file);
        assert_eq!(b.len(), 236);
        b.extend_from_slice(&[99, 130, 83, 99]);
        b.extend_from_slice(&self.opts);
        b
    }
}

/// The parameter request list EDK2's PXE base code sends.
pub const EDK2_PRL: &[u8] = &[
    1, 2, 3, 4, 5, 6, 12, 13, 15, 17, 18, 22, 23, 28, 40, 41, 42, 43, 50, 51, 54, 58, 59, 60, 66,
    67, 97, 128, 129, 130, 131, 132, 133, 134, 135,
];

fn uuid_opt() -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(&UUID_WIRE);
    v
}

/// An OVMF/EDK2 x64 PXE DISCOVER as its PXE base code sends it.
pub fn edk2_discover() -> Raw {
    Raw::request()
        .opt(53, &[1])
        .opt(57, &[0x05, 0xc0])
        .opt(55, EDK2_PRL)
        .opt(97, &uuid_opt())
        .opt(94, &[1, 3, 0])
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient:Arch:00007:UNDI:003000")
        .end()
}

/// The same client's REQUEST to the proxy on 4011, after it has an address.
pub fn edk2_request_4011() -> Raw {
    let mut r = Raw::request()
        .opt(53, &[3])
        .opt(57, &[0x05, 0xc0])
        .opt(55, EDK2_PRL)
        .opt(97, &uuid_opt())
        .opt(94, &[1, 3, 0])
        .opt(93, &[0, 7])
        .opt(60, b"PXEClient:Arch:00007:UNDI:003000")
        .end();
    r.ciaddr = [192, 0, 2, 100];
    r.flags = 0;
    r
}

/// An x64 UEFI HTTP boot DISCOVER.
pub fn http_discover() -> Raw {
    Raw::request()
        .opt(53, &[1])
        .opt(97, &uuid_opt())
        .opt(93, &[0, 16])
        .opt(60, b"HTTPClient:Arch:00016:UNDI:003000")
        .end()
}

/// A plain DISCOVER from an ordinary DHCP client.
pub fn plain_discover() -> Raw {
    Raw::request().opt(53, &[1]).opt(55, &[1, 3, 6, 15]).end()
}

pub fn arrival(port: u16) -> Arrival {
    let source = if port == 67 {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)
    } else {
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 100), 68)
    };
    Arrival {
        interface: "br-a".into(),
        address: SERVER,
        port,
        source,
    }
}

/// The checked snapshot of `policy`.
pub fn snapshot(policy: &Policy) -> PolicySnapshot {
    PolicySnapshot::new(policy.clone())
}

pub fn policy() -> Policy {
    let file = |stage: FirstStage, arch: BootArch, path: &str| StageFile {
        stage,
        arch,
        path: path.into(),
    };
    Policy {
        hold: false,
        protected: ProtectedList::Readable(Vec::new()),
        clients: BTreeMap::new(),
        jobs: Vec::new(),
        defaults: BTreeMap::from([
            (BootArch::X64Uefi, FirstStage::Ours),
            (BootArch::X64UefiHttp, FirstStage::Ours),
        ]),
        stage_files: vec![
            file(
                FirstStage::Ours,
                BootArch::X64Uefi,
                "fs/x64-uefi/pxe-loader.efi",
            ),
            file(
                FirstStage::Ours,
                BootArch::X64UefiHttp,
                "fs/x64-uefi-http/pxe-loader.efi",
            ),
            file(
                FirstStage::ShimOurs,
                BootArch::X64Uefi,
                "fs/x64-uefi/shimx64.efi",
            ),
            file(
                FirstStage::Vendor("debian-13".into()),
                BootArch::X64Uefi,
                "p/debian-13/shimx64.efi",
            ),
        ],
        http_port: 80,
        // Every MAC the tests send, so protection, jobs and stages decide.
        answer_only: [
            Mac(MAC),
            Mac([2, 0, 0, 0, 0, 9]),
            Mac([2, 0, 0, 0, 0, 0x0b]),
            Mac([2, 0, 0, 0, 0, 0x77]),
        ]
        .into_iter()
        .collect(),
    }
}
