//! Wake-on-LAN (SPEC Drivers, `wol`): the magic packet, broadcast to UDP port 9 from the
//! interface on the machine's VLAN, so multi-homing puts it on the right segment.

use pxe_model::Mac;

/// The UDP port the magic packet is sent to.
pub const PORT: u16 = 9;

/// Six octets of 0xff, then the MAC sixteen times.
pub fn magic_packet(mac: Mac) -> Vec<u8> {
    let mut out = vec![0xff; 6];
    for _ in 0..16 {
        out.extend_from_slice(&mac.0);
    }
    out
}

/// Sends the magic packet for `mac` as a broadcast on `device` only.
#[cfg(target_os = "linux")]
pub fn send(device: &str, mac: Mac) -> std::io::Result<()> {
    use std::net::{Ipv4Addr, SocketAddrV4};
    let socket = crate::sock::udp(device, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    socket.send_to(
        &magic_packet(mac),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, PORT),
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_layout() {
        let mac = Mac([0x52, 0x54, 0x00, 0xe2, 0xe0, 0x02]);
        let p = magic_packet(mac);
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xff; 6]);
        for i in 0..16 {
            assert_eq!(&p[6 + i * 6..12 + i * 6], &mac.0);
        }
    }
}
