//! `agent-pxe selfcheck` (SPEC Deployment): what must hold before the server starts, each a
//! named check with its evidence. The unit runs it before the server; a failed check stops the
//! start. The host is read through [`System`], so the checks are tested without one.

use std::path::Path;

use pxe_model::ProtectedList;
use serde::Serialize;

use crate::config::Config;

/// UDP ports every served interface binds: proxyDHCP, PXE, TFTP, syslog.
pub const UDP_PORTS: [u16; 4] = [67, 4011, 69, 514];

/// One check and what it saw.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub pass: bool,
    pub detail: String,
}

/// Every check, and whether all passed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub pass: bool,
    pub checks: Vec<Check>,
}

impl Report {
    fn new(checks: Vec<Check>) -> Report {
        Report {
            pass: checks.iter().all(|c| c.pass),
            checks,
        }
    }

    /// One line per check, `pass` or `FAIL` first.
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        self.checks.iter().fold(String::new(), |mut out, c| {
            let mark = if c.pass { "pass" } else { "FAIL" };
            let _ = writeln!(out, "{mark} {}: {}", c.name, c.detail);
            out
        })
    }
}

/// What the checks read from the host.
pub trait System {
    /// Whether the interface exists and is administratively up.
    fn up(&self, interface: &str) -> Result<bool, String>;
    fn address(&self, interface: &str) -> Option<std::net::Ipv4Addr>;
    /// Passes when forwarding is off globally and on the interface.
    fn forwarding(&self, interface: &str) -> Result<(), String>;
    /// Binds the UDP port (or the TCP one with `tcp`) on the interface and releases it.
    fn bindable(&self, interface: &str, port: u16, tcp: bool) -> Result<(), String>;
    /// Opens the directory as a served root and lists it.
    fn readable(&self, dir: &Path) -> Result<usize, String>;
    /// The loaded `agent_pxe` table as nft lists it, or why it could not be read.
    fn ruleset(&self) -> Result<String, String>;
}

fn check(name: impl Into<String>, result: Result<String, String>) -> Check {
    let (pass, detail) = match result {
        Ok(d) => (true, d),
        Err(d) => (false, d),
    };
    Check {
        name: name.into(),
        pass,
        detail,
    }
}

/// Runs every check against `config` on `system`.
pub fn run(config: &Config, system: &dyn System) -> Report {
    let mut checks = Vec::new();
    for i in &config.interfaces {
        let n = &i.name;
        checks.push(check(
            format!("{n} is up with an IPv4 address"),
            match (system.up(n), system.address(n)) {
                (Err(e), _) => Err(e),
                (Ok(false), _) => Err("the interface is down".to_owned()),
                (Ok(true), None) => Err("the interface has no IPv4 address".to_owned()),
                (Ok(true), Some(a)) => Ok(a.to_string()),
            },
        ));
        checks.push(check(
            format!("{n} forwarding is off"),
            system
                .forwarding(n)
                .map(|()| "ip_forward and the interface's forwarding are 0".to_owned()),
        ));
        let mut bound = Vec::new();
        let mut faults = Vec::new();
        let ports = UDP_PORTS
            .iter()
            .map(|p| (*p, false))
            .chain([(config.http_port, true)]);
        for (port, tcp) in ports {
            let name = format!("{}/{port}", if tcp { "tcp" } else { "udp" });
            match system.bindable(n, port, tcp) {
                Ok(()) => bound.push(name),
                Err(e) => faults.push(format!("{name}: {e}")),
            }
        }
        checks.push(check(
            format!("{n} ports bindable"),
            if faults.is_empty() {
                Ok(bound.join(" "))
            } else {
                Err(faults.join("; "))
            },
        ));
    }
    for m in &config.mounts {
        checks.push(check(
            format!("served root {} readable", m.dir.display()),
            system
                .readable(&m.dir)
                .map(|n| format!("{n} entries at prefix {:?}", m.prefix)),
        ));
    }
    let policy = config.policy();
    checks.push(check(
        "protected list readable",
        match &policy.policy().protected {
            ProtectedList::Readable(e) => Ok(format!("{} entries", e.len())),
            ProtectedList::Unreadable(why) => Err(format!("{why}; the server would answer nobody")),
        },
    ));
    // A configuration without a list does not load, so there is always one to show.
    let list = &config.answer_only;
    checks.push(check(
        "answer-only list",
        Ok(format!(
            "{} MACs: {}",
            list.len(),
            list.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    ));
    // The server makes the same comparison before it binds and every RECHECK after.
    checks.push(check(
        "loaded ruleset is the rendered one",
        crate::firewall::verify(config, &|n| system.address(n), system.ruleset()),
    ));
    Report::new(checks)
}

/// The running kernel and file system.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Default)]
pub struct Host;

#[cfg(target_os = "linux")]
impl System for Host {
    fn up(&self, interface: &str) -> Result<bool, String> {
        let flags = std::fs::read_to_string(format!("/sys/class/net/{interface}/flags"))
            .map_err(|e| format!("{interface}: {e}"))?;
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
            .map_err(|e| format!("{interface} flags: {e}"))?;
        // IFF_UP
        Ok(flags & 1 == 1)
    }

    fn address(&self, interface: &str) -> Option<std::net::Ipv4Addr> {
        pxe_net::iface::ipv4_address(interface).ok().flatten()
    }

    fn forwarding(&self, interface: &str) -> Result<(), String> {
        pxe_net::Sysctls::system()
            .check_forwarding(interface)
            .map_err(|e| e.to_string())
    }

    fn bindable(&self, interface: &str, port: u16, tcp: bool) -> Result<(), String> {
        let addr = std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, port);
        if tcp {
            pxe_net::sock::tcp_listener(interface, addr).map(drop)
        } else {
            pxe_net::sock::udp(interface, addr).map(drop)
        }
        .map_err(|e| e.to_string())
    }

    fn ruleset(&self) -> Result<String, String> {
        pxe_net::ruleset::read_loaded(crate::firewall::READ_BOUND)
    }

    fn readable(&self, dir: &Path) -> Result<usize, String> {
        served_root::ServedRoot::new(dir).map_err(|e| e.to_string())?;
        std::fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .try_fold(0usize, |n, e| e.map(|_| n + 1))
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    /// A host where everything holds except the one fault it names; its loaded ruleset is
    /// `rendered`.
    #[derive(Default)]
    struct Fake(Option<&'static str>, Option<String>);

    impl Fake {
        fn is(&self, fault: &str) -> bool {
            self.0 == Some(fault)
        }
    }

    impl System for Fake {
        fn up(&self, _: &str) -> Result<bool, String> {
            Ok(!self.is("down"))
        }
        fn address(&self, _: &str) -> Option<Ipv4Addr> {
            (!self.is("no-address")).then_some(Ipv4Addr::new(192, 0, 2, 1))
        }
        fn forwarding(&self, _: &str) -> Result<(), String> {
            if self.is("forwarding") {
                Err("ip_forward is 1".into())
            } else {
                Ok(())
            }
        }
        fn bindable(&self, _: &str, port: u16, _: bool) -> Result<(), String> {
            if self.is("busy-69") && port == 69 {
                Err("address in use".into())
            } else {
                Ok(())
            }
        }
        fn readable(&self, _: &Path) -> Result<usize, String> {
            if self.is("unreadable") {
                Err("permission denied".into())
            } else {
                Ok(3)
            }
        }
        fn ruleset(&self) -> Result<String, String> {
            match self.0 {
                Some("no-table") => Err("table inet agent_pxe not readable".into()),
                Some("other-table") => Ok("table inet agent_pxe {\n}\n".into()),
                _ => Ok(self.1.clone().unwrap_or_default()),
            }
        }
    }

    fn config(extra: &str) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("protected.toml"), "").unwrap();
        std::fs::create_dir(dir.path().join("srv")).unwrap();
        let text = format!(
            "[[interface]]\nname = \"ens160\"\nvlan = 54\n\n{extra}\n[static]\nprotected = \"protected.toml\"\n\n[[static.mount]]\nprefix = \"d\"\ndir = \"srv\"\n"
        );
        let c = Config::parse(&text, dir.path()).unwrap();
        (dir, c)
    }

    /// A host with `fault` whose loaded table is what `c` renders.
    fn fake(fault: Option<&'static str>, c: &Config) -> Fake {
        let rendered = crate::firewall::expected(c, &|_| Some(Ipv4Addr::new(192, 0, 2, 1)));
        Fake(fault, rendered.ok())
    }

    const LISTED: &str = "[clients]\nanswer_only = [\"52:54:00:e2:e0:01\"]\n";

    #[test]
    fn a_ready_host_passes_every_check() {
        let (_d, c) = config(LISTED);
        let r = run(&c, &fake(None, &c));
        assert!(r.pass, "{}", r.text());
        let names: Vec<&str> = r.checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names[..3],
            [
                "ens160 is up with an IPv4 address",
                "ens160 forwarding is off",
                "ens160 ports bindable"
            ]
        );
        assert_eq!(r.checks[2].detail, "udp/67 udp/4011 udp/69 udp/514 tcp/80");
        assert!(
            r.checks
                .iter()
                .any(|c| c.name == "answer-only list" && c.detail.contains("52:54:00:e2:e0:01"))
        );
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["pass"], true);
    }

    #[test]
    fn every_list_verifies_the_loaded_table_an_empty_one_included() {
        for list in [LISTED, "[clients]\nanswer_only = []\n"] {
            let (_d, c) = config(list);
            for fault in ["no-table", "other-table"] {
                let r = run(&c, &fake(Some(fault), &c));
                let failed: Vec<&str> = r
                    .checks
                    .iter()
                    .filter(|c| !c.pass)
                    .map(|c| c.name.as_str())
                    .collect();
                assert_eq!(
                    failed,
                    ["loaded ruleset is the rendered one"],
                    "{}",
                    r.text()
                );
            }
        }
    }

    #[test]
    fn each_fault_fails_its_check() {
        let (_d, c) = config(LISTED);
        for (fault, name) in [
            ("down", "ens160 is up with an IPv4 address"),
            ("no-address", "ens160 is up with an IPv4 address"),
            ("forwarding", "ens160 forwarding is off"),
            ("busy-69", "ens160 ports bindable"),
            ("unreadable", "served root"),
            ("no-table", "loaded ruleset is the rendered one"),
            ("other-table", "loaded ruleset is the rendered one"),
        ] {
            let r = run(&c, &fake(Some(fault), &c));
            assert!(!r.pass);
            let failed: Vec<&Check> = r.checks.iter().filter(|c| !c.pass).collect();
            // Without an address there is no ruleset to expect either.
            let also = usize::from(fault == "no-address");
            assert_eq!(failed.len(), 1 + also, "{}", r.text());
            assert!(failed[0].name.starts_with(name), "{}", r.text());
        }
    }

    #[test]
    fn an_unreadable_protected_list_fails() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::parse(
            &format!("[[interface]]\nname = \"ens160\"\nvlan = 54\n{LISTED}"),
            dir.path(),
        )
        .unwrap();
        let r = run(&c, &fake(None, &c));
        assert!(!r.pass);
        assert!(
            r.checks
                .iter()
                .any(|c| c.name == "protected list readable" && !c.pass)
        );
    }
}
