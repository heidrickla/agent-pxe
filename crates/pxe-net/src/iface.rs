//! Interface addresses, read from the kernel at the moment they are needed (SPEC: next-server
//! per interface), never from configuration.

use std::io;
use std::net::Ipv4Addr;

/// The first IPv4 address of `device`, or `None` when it has none or does not exist.
pub fn ipv4_address(device: &str) -> io::Result<Option<Ipv4Addr>> {
    let addrs = nix::ifaddrs::getifaddrs()?;
    Ok(addrs.filter(|a| a.interface_name == device).find_map(|a| {
        a.address?
            .as_sockaddr_in()
            .map(nix::sys::socket::SockaddrIn::ip)
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_its_address() {
        assert_eq!(ipv4_address("lo").unwrap(), Some(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn unknown_device_has_none() {
        assert_eq!(ipv4_address("no-such-if0").unwrap(), None);
    }
}
