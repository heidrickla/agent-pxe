//! Reading the IPv4 packets that arrive on one interface, whatever port they are for and
//! whatever program or firewall would take them first. Setup uses it to hear the DHCP servers
//! of a network without holding the DHCP client port. Needs `CAP_NET_RAW`.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use nix::sys::socket::{
    AddressFamily, LinkAddr, SockFlag, SockProtocol, SockType, recvfrom, setsockopt, socket,
    sockopt,
};
use nix::sys::time::TimeVal;

const ETHERTYPE_IPV4: u16 = 0x0800;
const UDP: u8 = 17;

/// A packet socket heard on one interface.
#[derive(Debug)]
pub struct Tap {
    fd: OwnedFd,
    index: usize,
}

/// One UDP datagram as it was on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub from: Ipv4Addr,
    pub to_port: u16,
    pub payload: Vec<u8>,
}

impl Tap {
    pub fn open(device: &str) -> io::Result<Tap> {
        let index = nix::net::if_::if_nametoindex(device)?;
        // Every protocol, filtered below: nix gives ETH_P_IP in host byte order.
        let fd = socket(
            AddressFamily::Packet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::EthAll,
        )?;
        Ok(Tap {
            fd,
            index: usize::try_from(index).unwrap_or(usize::MAX),
        })
    }

    /// The next UDP datagram on the interface, or `None` when `wait` passes or the packet
    /// that came was something else.
    pub fn next(&self, wait: Duration) -> io::Result<Option<Datagram>> {
        // A zero timeout would wait forever.
        let wait = wait.max(Duration::from_millis(1));
        let timeout = TimeVal::new(
            i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            i64::from(wait.subsec_micros()),
        );
        setsockopt(&self.fd, sockopt::ReceiveTimeout, &timeout)?;
        let mut buf = [0u8; 4096];
        let (n, from) = match recvfrom::<LinkAddr>(self.fd.as_raw_fd(), &mut buf) {
            Ok(r) => r,
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let ours = from.is_some_and(|f| {
            f.ifindex() == self.index && u16::from_be(f.protocol()) == ETHERTYPE_IPV4
        });
        Ok(ours
            .then(|| datagram(buf.get(..n).unwrap_or_default()))
            .flatten())
    }
}

/// The UDP datagram in a whole IPv4 packet; `None` for a fragment or anything malformed.
fn datagram(packet: &[u8]) -> Option<Datagram> {
    let (&first, _) = packet.split_first()?;
    let header = usize::from(first & 0x0f) * 4;
    let fragment = u16::from_be_bytes(packet.get(6..8)?.try_into().ok()?) & 0x3fff;
    if first >> 4 != 4 || header < 20 || packet.get(9) != Some(&UDP) || fragment != 0 {
        return None;
    }
    let from: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
    let udp = packet.get(header..)?;
    let to_port = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
    let length = u16::from_be_bytes(udp.get(4..6)?.try_into().ok()?);
    Some(Datagram {
        from: from.into(),
        to_port,
        payload: udp.get(8..usize::from(length))?.to_vec(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn packet() -> Vec<u8> {
        let mut p = vec![0x46, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 7];
        p.extend([255, 255, 255, 255, 1, 1, 1, 1]);
        p.extend([0, 67, 0, 68, 0, 11, 0, 0, b'a', b'b', b'c']);
        // Ethernet pads a short frame; the UDP length says what counts.
        p.extend([0; 8]);
        p
    }

    #[test]
    fn a_datagram_is_read_past_ip_options_and_without_padding() {
        let d = datagram(&packet()).unwrap();
        assert_eq!(d.from, Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!((d.to_port, d.payload.as_slice()), (68, &b"abc"[..]));
    }

    #[test]
    fn anything_else_is_none() {
        let with = |at: usize, v: u8| {
            let mut p = packet();
            *p.get_mut(at).unwrap() = v;
            datagram(&p)
        };
        assert_eq!(with(0, 0x66), None, "IPv6");
        assert_eq!(with(0, 0x44), None, "a header shorter than one");
        assert_eq!(with(9, 6), None, "TCP");
        assert_eq!(with(6, 0x20), None, "a fragment");
        assert_eq!(with(29, 4), None, "a length below the UDP header");
        assert_eq!(with(29, 200), None, "a length past the end");
        for cut in 0..32 {
            assert_eq!(datagram(packet().get(..cut).unwrap()), None);
        }
    }
}
