//! What setup reads about this computer's networks, from `ip` and the list of listening
//! programs.

use std::net::Ipv4Addr;

use guided_setup::System;
use guided_setup::check::Listener;
use pxe_model::Mac;
use serde_json::Value;

/// A network this computer can serve: an interface that is up with an IPv4 address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Link {
    pub(super) name: String,
    pub(super) mac: Mac,
    pub(super) address: Ipv4Addr,
    prefix: u8,
    /// Its VLAN id when it is a VLAN interface, else 0.
    pub(super) vlan: u16,
    /// The address is leased, so it can change.
    pub(super) leased: bool,
    /// This computer's way to the internet.
    pub(super) default_route: bool,
}

impl Link {
    /// The network in address/prefix form.
    pub(super) fn network(&self) -> String {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix.min(32)))
            .unwrap_or(0);
        format!(
            "{}/{}",
            Ipv4Addr::from(u32::from(self.address) & mask),
            self.prefix
        )
    }
}

/// Every Ethernet-like interface that is up with an IPv4 address, the default route's first.
pub(super) fn links(sys: &mut dyn System) -> Result<Vec<Link>, String> {
    let mut json = |args: &[&str]| -> Result<Vec<Value>, String> {
        let out = sys.run(args)?;
        serde_json::from_str(&out).map_err(|e| format!("cannot read what ip says: {e}"))
    };
    let routes = json(&["ip", "-j", "-4", "route", "show", "default"])?;
    let default = routes.first().and_then(|r| r.get("dev")?.as_str());
    let mut links: Vec<Link> = json(&["ip", "-j", "-d", "address", "show", "up"])?
        .iter()
        .filter_map(|l| link(l, default))
        .collect();
    links.sort_by_key(|l| !l.default_route);
    Ok(links)
}

fn link(l: &Value, default: Option<&str>) -> Option<Link> {
    let name = l.get("ifname")?.as_str()?;
    let ethernet = l.get("link_type")?.as_str()? == "ether";
    if !ethernet || !pxe_net::valid_interface_name(name) {
        return None;
    }
    let ipv4 = l.get("addr_info")?.as_array()?.iter().find(|a| {
        let is = |key: &str, value: &str| a.get(key).and_then(Value::as_str) == Some(value);
        is("family", "inet") && is("scope", "global")
    })?;
    let info = l.get("linkinfo");
    let vlan = info
        .filter(|i| i.get("info_kind").and_then(Value::as_str) == Some("vlan"))
        .and_then(|i| i.get("info_data")?.get("id")?.as_u64())
        .and_then(|id| u16::try_from(id).ok());
    Some(Link {
        name: name.to_owned(),
        mac: l.get("address")?.as_str()?.parse().ok()?,
        address: ipv4.get("local")?.as_str()?.parse().ok()?,
        prefix: u8::try_from(ipv4.get("prefixlen")?.as_u64()?).ok()?,
        vlan: vlan.unwrap_or(0),
        leased: ipv4.get("dynamic").and_then(Value::as_bool) == Some(true),
        default_route: default == Some(name),
    })
}

/// Whether other machines on `link` reach this listener through it.
pub(super) fn reachable(l: &Listener, link: &Link) -> bool {
    let (address, device) = match l.address.split_once('%') {
        Some((a, d)) => (a, Some(d)),
        None => (l.address.as_str(), None),
    };
    !l.is_local()
        && device.is_none_or(|d| d == link.name)
        && (matches!(address, "*" | "0.0.0.0" | "[::]")
            || address.starts_with('[')
            || address.parse() == Ok(link.address))
}

/// The other program that already takes `port` on `link`, if one does.
pub(super) fn holder<'a>(
    listeners: &'a [Listener],
    link: &Link,
    tcp: bool,
    port: u16,
) -> Option<&'a str> {
    listeners
        .iter()
        .find(|l| {
            // A socket on one IPv6 address leaves the IPv4 port free; one on all of them may not.
            let ipv6 = l.address.starts_with('[') && !l.address.starts_with("[::]");
            l.tcp == tcp
                && l.port == port
                && l.program != "agent-pxe"
                && !ipv6
                && reachable(l, link)
        })
        .map(|l| match l.program.as_str() {
            "" => "another program",
            p => p,
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(super) mod tests {
    use guided_setup::testing::Recorder;

    use super::*;

    pub(crate) const ADDRESSES: &str = r#"[
{"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
{"ifname":"eth1.51","link_type":"ether","address":"52:54:00:00:00:02","linkinfo":{"info_kind":"vlan","info_data":{"protocol":"802.1Q","id":51}},"addr_info":[{"family":"inet","local":"198.51.100.130","prefixlen":25,"scope":"global"}]},
{"ifname":"wan","link_type":"none","addr_info":[{"family":"inet","local":"203.0.113.1","prefixlen":32,"scope":"global"}]},
{"ifname":"eth2","link_type":"ether","address":"52:54:00:00:00:03","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]},
{"ifname":"eth0","link_type":"ether","address":"52:54:00:00:00:01","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24,"scope":"global","dynamic":true}]}
]"#;
    pub(crate) const ROUTE: &str = r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]"#;

    #[test]
    fn interfaces_that_can_be_served() {
        let mut sys = Recorder::default()
            .answer("ip -j -4 route", ROUTE)
            .answer("ip -j -d address", ADDRESSES);
        let l = links(&mut sys).unwrap();
        let seen: Vec<_> = l
            .iter()
            .map(|l| (l.name.as_str(), l.network(), l.vlan, l.leased))
            .collect();
        assert_eq!(
            seen,
            [
                ("eth0", "192.0.2.0/24".to_owned(), 0, true),
                ("eth1.51", "198.51.100.128/25".to_owned(), 51, false),
            ]
        );
    }

    #[test]
    fn who_holds_a_port_on_this_interface() {
        let mut sys = Recorder::default()
            .answer("ip -j -4 route", ROUTE)
            .answer("ip -j -d address", ADDRESSES);
        let eth0 = links(&mut sys).unwrap().remove(0);
        let at = |address: &str, program: &str| {
            [Listener {
                tcp: false,
                address: address.into(),
                port: 67,
                program: program.into(),
            }]
        };
        let held = |a: &str, p: &str| holder(&at(a, p), &eth0, false, 67).map(str::to_owned);
        for theirs in ["0.0.0.0", "*", "[::]", "0.0.0.0%eth0", "192.0.2.10"] {
            assert_eq!(held(theirs, "dnsmasq").as_deref(), Some("dnsmasq"));
        }
        for elsewhere in [
            "127.0.0.1",
            "127.0.0.53%lo",
            "0.0.0.0%virbr0",
            "198.51.100.130",
            "[fe80::1]%eth0",
        ] {
            assert_eq!(held(elsewhere, "dnsmasq"), None, "{elsewhere}");
        }
        assert_eq!(held("0.0.0.0", "").as_deref(), Some("another program"));
        assert_eq!(held("0.0.0.0%eth0", "agent-pxe"), None);
        assert_eq!(holder(&at("*", "x"), &eth0, true, 67), None);
    }
}
