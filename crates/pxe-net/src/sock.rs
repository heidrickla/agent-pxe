//! Sockets bound to one interface with `SO_BINDTODEVICE` (SPEC Multi-homing invariants): a
//! request is taken only from its own interface and the reply leaves by it.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::ops::RangeInclusive;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, SockaddrIn, bind, listen, setsockopt, socket,
    sockopt,
};

/// The listen backlog of a TCP listener.
const BACKLOG: i32 = 128;

fn bound(kind: SockType, device: &str, addr: SocketAddrV4) -> io::Result<OwnedFd> {
    let fd = socket(AddressFamily::Inet, kind, SockFlag::SOCK_CLOEXEC, None)?;
    // Each interface has its own socket on the same port, which differing devices allow; the
    // address reuse covers restarts while old connections linger.
    setsockopt(&fd, sockopt::ReuseAddr, &true)?;
    setsockopt(
        &fd,
        sockopt::BindToDevice,
        &std::ffi::OsString::from(device),
    )?;
    bind(fd.as_raw_fd(), &SockaddrIn::from(addr))?;
    Ok(fd)
}

/// A UDP socket on `addr` taking and sending datagrams on `device` only, allowed to send
/// broadcasts (proxyDHCP offers from port 67, Wake-on-LAN).
pub fn udp(device: &str, addr: SocketAddrV4) -> io::Result<UdpSocket> {
    let fd = bound(SockType::Datagram, device, addr)?;
    setsockopt(&fd, sockopt::Broadcast, &true)?;
    Ok(UdpSocket::from(fd))
}

/// A UDP transfer socket on `ip` and a free port of `ports`, taking and sending datagrams on
/// `device` only (SPEC TFTP, transfer ports). The ports are tried from `first` on, wrapping,
/// and each bind is exclusive (no address reuse), so a port in use is skipped. The ruleset
/// drops unlisted MACs on these ports before its established-state accept.
pub fn udp_transfer(
    device: &str,
    ip: Ipv4Addr,
    ports: RangeInclusive<u16>,
    first: u16,
) -> io::Result<UdpSocket> {
    let (low, high) = (*ports.start(), *ports.end());
    let span = u32::from(high.saturating_sub(low)) + 1;
    let offset = u32::from(first.saturating_sub(low)) % span;
    for i in 0..span {
        let port = u16::try_from(u32::from(low) + (offset + i) % span).unwrap_or(high);
        let fd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        setsockopt(
            &fd,
            sockopt::BindToDevice,
            &std::ffi::OsString::from(device),
        )?;
        match bind(
            fd.as_raw_fd(),
            &SockaddrIn::from(SocketAddrV4::new(ip, port)),
        ) {
            Ok(()) => return Ok(UdpSocket::from(fd)),
            Err(nix::errno::Errno::EADDRINUSE) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("every transfer port {low}-{high} is in use"),
    ))
}

/// A TCP listener on `addr` accepting connections that arrive on `device` only; accepted
/// sockets inherit the device.
pub fn tcp_listener(device: &str, addr: SocketAddrV4) -> io::Result<TcpListener> {
    let fd = bound(SockType::Stream, device, addr)?;
    listen(&fd, Backlog::new(BACKLOG)?)?;
    Ok(TcpListener::from(fd))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    use super::*;

    const BOUND: Duration = Duration::from_secs(5);

    fn lo(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[test]
    fn udp_on_loopback_device() {
        let a = udp("lo", lo(0)).unwrap();
        let b = udp("lo", lo(0)).unwrap();
        b.set_read_timeout(Some(BOUND)).unwrap();
        a.send_to(b"ping", b.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = b.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from, a.local_addr().unwrap());
    }

    #[test]
    fn tcp_on_loopback_device() {
        let l = tcp_listener("lo", lo(0)).unwrap();
        let mut c = TcpStream::connect_timeout(&l.local_addr().unwrap(), BOUND).unwrap();
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(BOUND)).unwrap();
        c.write_all(b"hi").unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hi");
    }

    #[test]
    fn transfer_sockets_take_free_ports_of_their_range_only() {
        let a = udp_transfer("lo", Ipv4Addr::LOCALHOST, 61990..=61991, 61991).unwrap();
        assert_eq!(a.local_addr().unwrap().port(), 61991);
        let b = udp_transfer("lo", Ipv4Addr::LOCALHOST, 61990..=61991, 61991).unwrap();
        assert_eq!(
            b.local_addr().unwrap().port(),
            61990,
            "a port in use is skipped"
        );
        let full = udp_transfer("lo", Ipv4Addr::LOCALHOST, 61990..=61991, 61990);
        assert_eq!(full.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn unknown_device_fails() {
        assert!(udp("no-such-if0", lo(0)).is_err());
    }
}
