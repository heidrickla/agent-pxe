//! Per-interface sockets, interface address discovery and the multi-homing checks.
//!
//! The firewall rendering, the sysctl checks, the neighbour table reader and the Wake-on-LAN
//! packet are pure and build everywhere; sockets and address discovery need Linux
//! (`SO_BINDTODEVICE`, `getifaddrs`).

pub mod firewall;
pub mod forwarding;
#[cfg(target_os = "linux")]
pub mod iface;
pub mod neighbour;
pub mod ruleset;
#[cfg(target_os = "linux")]
pub mod sock;
#[cfg(target_os = "linux")]
pub mod tap;
pub mod wol;

pub use firewall::{FirewallInterface, FirewallPorts, render};
pub use forwarding::{ForwardingFault, Sysctls};
pub use neighbour::{NeighbourCache, neighbour_mac, parse_arp};
pub use wol::magic_packet;

/// Whether `name` can be a Linux interface name: 1 to 15 octets of letters, digits, `-`, `_`,
/// `.` and `@`, and not `.` or `..`. Names are joined into `/proc` paths and nftables rules, so
/// nothing else passes.
pub fn valid_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

#[cfg(test)]
mod tests {
    use super::valid_interface_name;

    #[test]
    fn interface_names() {
        for good in ["br-a", "ens160", "eth0.54", "veth_x", "a"] {
            assert!(valid_interface_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a b",
            "sixteen-chars-xx",
            "x\"y",
            "br;a",
        ] {
            assert!(!valid_interface_name(bad), "{bad}");
        }
    }
}
