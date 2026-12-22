//! Who already answers machines that start from the network: one question put to a network as
//! a machine about to boot would put it, and what each server offered. Nothing is accepted,
//! so no address is taken.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use pxe_dhcp::codec::BOOTREPLY;
use pxe_dhcp::{Packet, build, opt, parse};
use pxe_model::Mac;
use pxe_net::tap::{Datagram, Tap};

/// How long servers have to answer; dnsmasq alone may ping an address for 3 s before it
/// offers it.
const WINDOW: Duration = Duration::from_secs(6);
/// When the question is put again, for a server that missed the first.
const AGAIN: Duration = Duration::from_secs(2);
const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;

/// What one server offers a machine that starts from the network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Offers {
    pub(super) address: bool,
    /// A boot file or a boot menu: it is a PXE server too.
    pub(super) boot: bool,
}

/// The servers that answered, by address.
pub(super) type Servers = BTreeMap<Ipv4Addr, Offers>;

/// Asks on `device` as each of `macs` and returns who answered. `own` is the interface's own
/// address, whose answers (a server this computer already runs) are left out.
pub(super) fn servers(
    device: &str,
    own: Ipv4Addr,
    macs: &BTreeSet<Mac>,
) -> Result<Servers, String> {
    let fault = |e: std::io::Error| format!("cannot ask for DHCP servers on {device}: {e}");
    let tap = Tap::open(device).map_err(fault)?;
    let any = |port| SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    // A DHCP client of this computer may hold the port; servers answer to 68 either way.
    let socket = pxe_net::sock::udp(device, any(DHCP_CLIENT))
        .or_else(|_| pxe_net::sock::udp(device, any(0)))
        .map_err(fault)?;
    let asked: BTreeMap<u32, Mac> = macs
        .iter()
        .enumerate()
        .map(|(i, mac)| (xid(i), *mac))
        .collect();
    let ask = || {
        for (xid, mac) in &asked {
            let question = discover(*mac, *xid)?;
            socket
                .send_to(
                    &question,
                    SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_SERVER),
                )
                .map_err(fault)?;
        }
        Ok::<(), String>(())
    };
    let start = Instant::now();
    let mut again = false;
    let mut found = Servers::new();
    ask()?;
    while let Some(left) = WINDOW.checked_sub(start.elapsed()) {
        if !again && start.elapsed() >= AGAIN {
            again = true;
            ask()?;
        }
        if let Some(d) = tap
            .next(left.min(Duration::from_millis(250)))
            .map_err(fault)?
            && let Some((server, offers)) = offer(&d, &asked)
            && server != own
        {
            let seen = found.entry(server).or_default();
            seen.address |= offers.address;
            seen.boot |= offers.boot;
        }
    }
    Ok(found)
}

/// What `d` offers, when it answers one of our questions.
fn offer(d: &Datagram, asked: &BTreeMap<u32, Mac>) -> Option<(Ipv4Addr, Offers)> {
    let p = parse(&d.payload).ok().filter(|p| {
        d.to_port == DHCP_CLIENT
            && p.op == BOOTREPLY
            && opt::message_type(&p.options) == Some(opt::OFFER)
    })?;
    let mac = asked.get(&p.xid)?;
    if !p.chaddr.starts_with(&mac.0) {
        return None;
    }
    // A relayed answer comes from the relay; option 54 names the server itself.
    let server = p
        .options
        .get(opt::SERVER_ID)
        .and_then(|id| <[u8; 4]>::try_from(id).ok())
        .map_or(d.from, Ipv4Addr::from);
    let says_pxe = p
        .options
        .get(opt::VENDOR_CLASS)
        .is_some_and(|c| c.starts_with(b"PXEClient"));
    Some((
        server,
        Offers {
            address: !p.yiaddr.is_unspecified(),
            boot: !p.file_name().is_empty()
                || p.options.get(opt::BOOTFILE_NAME).is_some()
                || says_pxe,
        },
    ))
}

/// A transaction id nobody else is using: the clock and the process id.
fn xid(i: usize) -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    (nanos ^ std::process::id().rotate_left(16)).wrapping_add(
        u32::try_from(i)
            .unwrap_or_default()
            .wrapping_mul(0x9e37_79b1),
    )
}

/// The first question of an x86-64 UEFI machine that starts from the network (RFC 4578).
fn discover(mac: Mac, xid: u32) -> Result<Vec<u8>, String> {
    let mut p = Packet::empty();
    p.op = pxe_dhcp::codec::BOOTREQUEST;
    p.htype = 1;
    p.hlen = 6;
    p.xid = xid;
    // Answer by broadcast: this computer does not have the address it is offered.
    p.flags = 0x8000;
    if let Some(c) = p.chaddr.get_mut(..6) {
        c.copy_from_slice(&mac.0);
    }
    p.options.set(opt::MESSAGE_TYPE, [opt::DISCOVER]);
    p.options.set(
        opt::PARAMETER_REQUEST_LIST,
        [1, 3, 6, 43, 54, 60, 66, 67, 97],
    );
    p.options
        .set(opt::VENDOR_CLASS, "PXEClient:Arch:00007:UNDI:003016");
    p.options.set(opt::CLIENT_ARCH, [0, 7]);
    p.options.set(opt::CLIENT_NDI, [1, 3, 16]);
    build(&p).map_err(|e| format!("{e:?}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MAC: Mac = Mac([0x52, 0x54, 0, 1, 2, 3]);
    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn answer(change: impl FnOnce(&mut Packet)) -> Option<(Ipv4Addr, Offers)> {
        let mut p = parse(&discover(MAC, 7).unwrap()).unwrap();
        p.op = BOOTREPLY;
        for code in [
            opt::VENDOR_CLASS,
            opt::PARAMETER_REQUEST_LIST,
            opt::CLIENT_ARCH,
        ] {
            p.options.remove(code);
        }
        p.options.set(opt::MESSAGE_TYPE, [opt::OFFER]);
        p.yiaddr = Ipv4Addr::new(192, 0, 2, 50);
        change(&mut p);
        let d = Datagram {
            from: SERVER,
            to_port: DHCP_CLIENT,
            payload: build(&p).unwrap(),
        };
        offer(&d, &BTreeMap::from([(7, MAC)]))
    }

    #[test]
    fn a_router_a_boot_server_and_one_that_is_both() {
        let is = |address, boot| Some((SERVER, Offers { address, boot }));
        // Many routers name themselves as the next server and offer no file.
        assert_eq!(answer(|p| p.siaddr = SERVER), is(true, false));
        assert_eq!(
            answer(|p| {
                p.yiaddr = Ipv4Addr::UNSPECIFIED;
                p.options.set(opt::VENDOR_CLASS, "PXEClient");
            }),
            is(false, true)
        );
        assert_eq!(
            answer(|p| p.options.set(opt::BOOTFILE_NAME, "pxelinux.0")),
            is(true, true)
        );
        assert_eq!(
            answer(|p| p.file.get_mut(..3).unwrap().copy_from_slice(b"x.0")),
            is(true, true)
        );
    }

    #[test]
    fn a_server_behind_a_relay_is_named_itself() {
        let far = Ipv4Addr::new(198, 51, 100, 9);
        let (server, _) = answer(|p| p.options.set(opt::SERVER_ID, far.octets())).unwrap();
        assert_eq!(server, far);
    }

    #[test]
    fn answers_to_others_are_not_ours() {
        assert_eq!(answer(|p| p.xid = 8), None);
        assert_eq!(answer(|p| p.chaddr = [9; 16]), None);
        assert_eq!(answer(|p| p.op = pxe_dhcp::codec::BOOTREQUEST), None);
        assert_eq!(
            answer(|p| p.options.set(opt::MESSAGE_TYPE, [opt::ACK])),
            None
        );
    }
}
